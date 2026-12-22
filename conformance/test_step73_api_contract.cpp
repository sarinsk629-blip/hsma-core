// HSMA :: test_step73 - P9: the EXTERNAL API CONTRACT conformance.
//
// The Dec-2026 external PoUW experiment (three receipts) caught two real
// API defects that every external client had to detect and work around:
//
//   [S1] the auth gate: POST without a valid Bearer key is a 401 — the
//        contract gate every external client meets first.
//   [S2] THE FIELD SWAP (DEF-424): the submit response used to carry the
//        TIER LABEL in "commitment" and the INPUT COMMITMENT hex in
//        "verification". The contract is now EXACT and pinned FAIL-CLOSED:
//        "tier" = fleet/anchor label, "commitment" = SHA256(le(A)||le(B)),
//        NO "verification" field at queue time (nothing is verified yet).
//   [S3] THE DEAD CLAMP (DEF-423): out-of-range n used to be silently
//        clamped to 64 (the documented 400 was dead code; n=512 ran as
//        n=64). Out-of-range is now a hard 400 and NOTHING is queued.
//   [S4] the band gate: 64<n<=256 on a CPU-only node (no HSMA_TESTNET_CPU_FOLD)
//        is a 400 with the honest note — the label IS the contract.
//   [S5] the no-input queue: a bare {"n":..} queues with NO commitment
//        field (nothing ingested = nothing committed).
//   [S6] the result contract: status/verified/result — the returned C is
//        decoded and checked against the analytic answer (no floats).
//   [S7] the claim_inputs contract: the preimage a/b/c hex round-trips to
//        the exact ingested elements; the route is Bearer-gated (401 bare).
//   [S8] the verifier zero state: /verifier honestly reports has_receipt:false
//        before any epoch audit — the zero state is itself a contract.
//
// ONE process, the REAL serve_request over a socketpair — the exact bytes an
// external operator sees. Honest boundary: this pins the API CONTRACT, not
// the consensus effect (that is step72's seam and the fleet soak).
#include <hsma/explorer.hpp>
#include <hsma/fe.hpp>
#include <hsma/pouw.hpp>
#include <hsma/pouw/gemm_backend.hpp>
#include <hsma/sha256.hpp>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>
#include <mutex>
#include <sys/socket.h>
#include <unistd.h>
using namespace hsma;

static int fails = 0;
#define CHECK(cond, msg) do { if (!(cond)) { \
    std::printf("FAIL: %s (line %d)\n", msg, __LINE__); ++fails; } } while (0)

static std::vector<std::uint8_t> canon(const fp::fe& x) {
    std::vector<std::uint8_t> out(32);
    fp::fe_to_le_bytes(x, reinterpret_cast<std::byte*>(out.data()));
    return out;
}
static std::string hex(const std::vector<std::uint8_t>& b) {
    static const char* d = "0123456789abcdef";
    std::string s; for (auto v : b) { s += d[v >> 4]; s += d[v & 15]; } return s;
}
static std::string hex_of_fe(const fp::fe& x) { return hex(canon(x)); }

// one HTTP exchange against the REAL serve_request (the step47 harness)
static std::string http_call(const std::string& req) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return "SOCKETPAIR FAIL";
    {   struct timeval tv{.tv_sec = 10, .tv_usec = 0};
        setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)); }
    std::size_t off = 0;
    while (off < req.size()) {
        const ssize_t w = write(sv[1], req.data() + off, req.size() - off);
        if (w <= 0) break;
        off += (std::size_t)w;
    }
    explorer::serve_request(sv[0], explorer::NodeState{});
    std::string resp; char buf[8192]; ssize_t r;
    while ((r = read(sv[1], buf, sizeof(buf))) > 0) resp.append(buf, (std::size_t)r);
    close(sv[1]);
    return resp;
}
static std::string body_of(const std::string& resp) {
    const auto p = resp.find("\r\n\r\n");
    return (p == std::string::npos) ? std::string{} : resp.substr(p + 4);
}
// exact string-field extraction: finds "\"key\":\"" and reads to the next quote
static bool json_field(const std::string& j, const char* key, std::string& out) {
    std::string pat = std::string("\"") + key + "\":";
    const auto p = j.find(pat);
    if (p == std::string::npos) return false;
    std::size_t i = p + pat.size();
    if (i < j.size() && j[i] == '"') {
        const auto e = j.find('"', i + 1);
        if (e == std::string::npos) return false;
        out = j.substr(i + 1, e - i - 1);
        return true;
    }
    // numeric/boolean: read to the next ',' or '}'
    const auto e = j.find_first_of(",}", i);
    out = j.substr(i, e - i);
    return true;
}
static std::string post(const std::string& body) {
    return "POST /submit_gemm HTTP/1.1\r\nHost: t\r\n"
           "Authorization: Bearer hsma_founder_testnet_key\r\n"
           "Content-Type: application/json\r\n"
           "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
}
static std::size_t queued_count() { return explorer::g_work_queue.size(); }

// the worker step — the node's pulse-gate code path, run inline (step47 law):
// pick up the queued item, GEMM it, prove v2, verify, publish the result.
static bool run_worker(std::uint64_t wid, bool faucet_fill) {
    for (auto& q : explorer::g_work_queue) {
        if (q.id != wid) continue;
        q.status = explorer::WorkStatus::PROCESSING;
        const unsigned gn = (unsigned)q.n;
        std::vector<fp::fe> gA = q.has_inputs ? q.A_in : std::vector<fp::fe>{};
        std::vector<fp::fe> gB = q.has_inputs ? q.B_in : std::vector<fp::fe>{};
        if (!q.has_inputs && faucet_fill) {   // bare submit: deterministic fill
            for (unsigned k = 0; k < gn * gn; ++k) {
                gA.push_back(fp::fe_from_u64(4 * k + 1));
                gB.push_back(fp::fe_from_u64(1));
            }
        }
        std::vector<fp::fe> gC((std::size_t)gn * gn);
        pouw::gemm_cpu(gA.data(), gB.data(), gC.data(), gn);
        const auto PP = pouw::prove_gemm_v2(gA, gB, gC, gn, gn, gn);
        const bool ok = pouw::verify_gemm_v2(PP, gA, gB, gC);
        q.verified = ok;
        q.status = ok ? explorer::WorkStatus::DONE : explorer::WorkStatus::FAILED;
        if (ok) {
            q.has_result = true;
            for (const auto& fe : gC) {
                auto ob = canon(fe);
                q.result_bytes.insert(q.result_bytes.end(), ob.begin(), ob.end());
            }
        }
        explorer::g_work_done[q.id] = q;
        return ok;
    }
    return false;
}

int main() {
    // isolate the CWD so the explorer's api_keys.txt write stays in a temp dir
    char tpl[] = "/tmp/step73_cwd_XXXXXX";
    const char* dir = mkdtemp(tpl);
    if (!dir) { std::printf("FAIL: mkdtemp\n"); return 1; }
    if (chdir(dir) != 0) { std::printf("FAIL: chdir\n"); return 1; }

    const unsigned n = 2;
    std::vector<std::uint8_t> rawA, rawB;
    std::vector<fp::fe> A, B;
    for (unsigned k = 0; k < n * n; ++k) {
        A.push_back(fp::fe_from_u64(k + 1));
        B.push_back(fp::fe_from_u64(100 + k));
        auto a = canon(A.back()); auto b = canon(B.back());
        rawA.insert(rawA.end(), a.begin(), a.end());
        rawB.insert(rawB.end(), b.begin(), b.end());
    }
    std::uint8_t ic[32];
    {   std::vector<std::uint8_t> cat(rawA.size() + rawB.size());
        std::memcpy(cat.data(), rawA.data(), rawA.size());
        std::memcpy(cat.data() + rawA.size(), rawB.data(), rawB.size());
        digest::sha256(cat.data(), cat.size(), ic); }
    std::string ic_hex; for (int k = 0; k < 32; ++k) {
        char h[3]; std::snprintf(h, 3, "%02x", ic[k]); ic_hex += h; }

    // ══ [S1] the auth gate ══
    {
        const std::string r = http_call("POST /submit_gemm HTTP/1.1\r\nHost: t\r\n"
            "Content-Length: 7\r\n\r\n{\"n\":2}");
        CHECK(r.find("401 Unauthorized") != std::string::npos, "bare POST -> 401");
        CHECK(queued_count() == 0, "unauthenticated submit queues NOTHING");
    }

    // ══ [S2] THE FIELD-SWAP REGRESSION (DEF-424) ══
    std::uint64_t wid_ingested = 0;
    {
        const std::string body = "{\"n\":" + std::to_string(n) + ",\"a\":\"" + hex(rawA)
                               + "\",\"b\":\"" + hex(rawB) + "\"}";
        const std::string r = http_call(post(body));
        const std::string j = body_of(r);
        CHECK(r.find("200 OK") != std::string::npos, "ingested submit -> 200");
        CHECK(j.find("\"ingested\":true") != std::string::npos, "ingested:true");

        std::string v;
        CHECK(json_field(j, "commitment", v) && v == ic_hex,
              "commitment == SHA256(le(A)||le(B)) — the REAL commitment in its OWN field");
        CHECK(json_field(j, "tier", v) && v == "fleet", "tier == fleet (n<=64)");
        CHECK(j.find("\"verification\"") == std::string::npos,
              "NO \"verification\" field at queue time (the swapped field is GONE)");
        CHECK(j.find("\"commitment\":\"fleet\"") == std::string::npos
           && j.find("\"commitment\":\"anchor") == std::string::npos,
              "commitment never carries the tier label (the swap, pinned dead)");
        CHECK(j.find("\"commitment_law\":\"sha256(le(A)||le(B))\"") != std::string::npos,
              "commitment_law stated on the wire");
        CHECK(json_field(j, "work_id", v) && !v.empty(), "work_id present");
        wid_ingested = std::strtoull(v.c_str(), nullptr, 10);
        CHECK(queued_count() == 1, "the ingested item is queued exactly once");
    }

    // ══ [S2b] THE WHITESPACE INGESTION REGRESSION (DEF-425) ══
    {
        // a DIFFERENT workload, sent pretty-printed (spaces around the colons —
        // what any standard JSON encoder produces). The old literal `"a":"`
        // search silently missed it and the node would have proven ITS OWN
        // faucet matrices while returning a normal-looking queued response.
        std::vector<std::uint8_t> rA2, rB2;
        for (unsigned k = 0; k < n * n; ++k) {
            auto a = canon(fp::fe_from_u64(k + 7));
            auto b = canon(fp::fe_from_u64(200 + k));
            rA2.insert(rA2.end(), a.begin(), a.end());
            rB2.insert(rB2.end(), b.begin(), b.end());
        }
        std::uint8_t ic2[32];
        {   std::vector<std::uint8_t> cat(rA2.size() + rB2.size());
            std::memcpy(cat.data(), rA2.data(), rA2.size());
            std::memcpy(cat.data() + rA2.size(), rB2.data(), rB2.size());
            digest::sha256(cat.data(), cat.size(), ic2); }
        std::string ic2_hex; for (int k = 0; k < 32; ++k) {
            char h[3]; std::snprintf(h, 3, "%02x", ic2[k]); ic2_hex += h; }
        const std::string body = "{ \"n\": 2, \"a\": \"" + hex(rA2)
                               + "\", \"b\": \"" + hex(rB2) + "\" }";
        const std::string r = http_call(post(body));
        const std::string j = body_of(r);
        CHECK(r.find("200 OK") != std::string::npos, "pretty-printed submit -> 200");
        CHECK(j.find("\"ingested\":true") != std::string::npos,
              "whitespace body INGESTS (was: silent faucet substitution)");
        std::string v;
        CHECK(json_field(j, "commitment", v) && v == ic2_hex,
              "the ingested bytes are the CLIENT's bytes (commitment over the real a/b)");
    }

    // ══ [S3] THE DEAD-CLAMP REGRESSION (DEF-423) ══
    {
        const std::size_t before = queued_count();
        std::string r = http_call(post("{\"n\":300}"));
        std::string j = body_of(r);
        CHECK(r.find("400 Bad Request") != std::string::npos, "n=300 -> 400 (was silent clamp to 64)");
        CHECK(j.find("n out of range") != std::string::npos, "the rejection names the law");
        r = http_call(post("{\"n\":0}"));
        CHECK(r.find("400 Bad Request") != std::string::npos, "n=0 -> 400");
        CHECK(queued_count() == before, "rejected n queues NOTHING");
    }

    // ══ [S4] the band gate ══
    {
        if (!pouw::gpu_available() && !explorer::cpu_fold_band_allowed(65)) {
            const std::string r = http_call(post("{\"n\":65}"));
            const std::string j = body_of(r);
            CHECK(r.find("400 Bad Request") != std::string::npos, "n=65 CPU-only -> 400");
            CHECK(j.find("HSMA_TESTNET_CPU_FOLD") != std::string::npos,
                  "the 400 names the honest testnet escape hatch");
        } else {
            std::printf("[skip] GPU backend or CPU_FOLD env active — band gate runs on the node\n");
        }
    }

    // ══ [S5] the no-input queue ══
    std::uint64_t wid_bare = 0;
    {
        const std::string r = http_call(post("{\"n\":4}"));
        const std::string j = body_of(r);
        CHECK(r.find("200 OK") != std::string::npos, "bare submit -> 200");
        CHECK(j.find("\"status\":\"queued\"") != std::string::npos, "status queued");
        CHECK(j.find("\"commitment\"") == std::string::npos,
              "no ingested data -> NO commitment field (nothing committed)");
        std::string v;
        CHECK(json_field(j, "work_id", v) && !v.empty(), "bare submit carries work_id");
        wid_bare = std::strtoull(v.c_str(), nullptr, 10);
    }

    // ══ [S6] the result contract (the worker step, inline — the node loop's code path) ══
    {
        CHECK(run_worker(wid_bare, true), "the n=4 faucet-filled proof verifies");
        const std::string r = http_call("GET /result/" + std::to_string(wid_bare)
                                        + " HTTP/1.1\r\nHost: t\r\n\r\n");
        const std::string j = body_of(r);
        std::string v;
        CHECK(r.find("200 OK") != std::string::npos, "result -> 200");
        CHECK(json_field(j, "status", v) && v == "DONE", "status DONE");
        CHECK(json_field(j, "verified", v) && v == "true", "verified true");
        CHECK(json_field(j, "result", v) && v.size() == 16 * 64, "result hex = n*n*64 chars");
        // decode C and check the analytic answer WITHOUT floats:
        // A[i][k] = 4*(4i+k)+1, B=1  =>  C[i][j] = sum_k A[i][k] = 64i + 28
        bool anal = true;
        for (unsigned i = 0; i < 4 && anal; ++i)
            for (unsigned jj = 0; jj < 4 && anal; ++jj) {
                const std::size_t off = ((std::size_t)(i * 4 + jj)) * 64;
                // canonical LE: limb-0 = first 8 bytes, LSB first (decode_result.py law)
                std::uint64_t limb = 0;
                for (int b = 7; b >= 0; --b)
                    limb = (limb << 8) | (std::uint64_t)std::strtoul(
                               v.substr(off + (std::size_t)(2 * b), 2).c_str(), nullptr, 16);
                if (limb != (std::uint64_t)(64 * i + 28)) {
                    std::printf("[diag] C[%u][%u] limb0=%llu expected=%llu elem_hex=%.16s\n",
                                i, jj, (unsigned long long)limb,
                                (unsigned long long)(64 * i + 28), v.substr(off, 16).c_str());
                    anal = false;
                }
            }
        CHECK(anal, "returned C matches the analytic answer (no floats)");
    }

    // ══ [S7] the claim_inputs contract ══
    {
        CHECK(run_worker(wid_ingested, false), "the ingested proof verifies");
        const std::string r1 = http_call("GET /claim_inputs/" + std::to_string(wid_ingested)
            + " HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer hsma_founder_testnet_key\r\n\r\n");
        CHECK(r1.find("200 OK") != std::string::npos, "claim_inputs -> 200 with key");
        const std::string j1 = body_of(r1);
        std::string a_hex, b_hex, c_hex;
        CHECK(json_field(j1, "a", a_hex) && a_hex.size() == rawA.size() * 2, "a hex = n*n*64");
        CHECK(json_field(j1, "b", b_hex) && b_hex.size() == rawB.size() * 2, "b hex = n*n*64");
        CHECK(a_hex == hex(rawA) && b_hex == hex(rawB),
              "the preimage round-trips to the EXACT ingested elements");
        std::string rb;
        {   std::lock_guard<std::mutex> lk(explorer::g_work_mutex);
            auto it = explorer::g_work_done.find(wid_ingested);
            CHECK(it != explorer::g_work_done.end() && it->second.has_result, "result bytes live");
            if (it != explorer::g_work_done.end()) rb = hex(it->second.result_bytes); }
        CHECK(json_field(j1, "c", c_hex) && c_hex == rb, "c hex == the published result bytes");
        const std::string r2 = http_call("GET /claim_inputs/" + std::to_string(wid_ingested)
                                         + " HTTP/1.1\r\nHost: t\r\n\r\n");
        CHECK(r2.find("401 Unauthorized") != std::string::npos, "claim_inputs bare -> 401");
    }

    // ══ [S8] the verifier zero state ══
    {
        const std::string r = http_call("GET /verifier HTTP/1.1\r\nHost: t\r\n\r\n");
        const std::string j = body_of(r);
        CHECK(r.find("200 OK") != std::string::npos, "verifier -> 200");
        CHECK(j.find("\"has_receipt\":false") != std::string::npos,
              "the HONEST zero state: no epoch audit yet");
        CHECK(j.find("\"pool_size\":0") != std::string::npos, "pool_size 0 before any claim");
    }

    if (chdir("/") != 0) {}
    {   std::string cmd = std::string("rm -rf ") + dir;
        if (system(cmd.c_str()) != 0) {} }

    std::printf("%s\n", fails
        ? "test_step73: FAILED"
        : "test_step73: ALL PASS — the external API contract is EXACT: tier/commitment named truthfully, out-of-range n is a hard 400, the preimage round-trips, the zero states stay honest");
    return fails ? 1 : 0;
}
