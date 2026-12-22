// HSMA :: test_step74 - the DUPLICATE-WORK RESISTANCE conformance (DEF-426).
//
// The Dec-2026 external audit (ChatGPT, 30-claim inference experiment) asked
// the exact question the settlement law could not answer:
//
//   "Can the same computation be submitted repeatedly to earn useful-work
//    credit repeatedly?" — and the honest code answer was YES:
//    settle_claim's once-only law was keyed by work_id ALONE
//    (usefulwork.hpp, the pre-DEF-426 form), and g_useful_settled was
//    CLEARED at every epoch ceremony reset (epoch_node.cpp
//    reset_epoch_ceremony). Identical matrices under a fresh work id — or
//    the SAME work id in a later epoch — re-settled full credit every time.
//
// This test pins the fix, FAIL-CLOSED, at every layer:
//
//   [S1] the canonical workload identity (content law, usefulwork.hpp (e)):
//        cid = SHA256("HSMA/POUW/WORK-CONTENT/v1" || le32(n) || ic) —
//        deterministic, shape-sensitive, input-sensitive, and INDEPENDENT of
//        work_id/submitter/node/epoch. Pinned against a pure-Python mirror
//        (the same hashlib digest an independent auditor computes).
//   [S2] the composed settlement law: identical (n,A,B) under a fresh work
//        id settles ZERO; the SAME work id replayed later still settles ZERO
//        even after the per-epoch map is cleared (the content registry is
//        process-persistent); a FAILED proof does not burn the identity; the
//        band law still refuses n<=64; legitimate repeated inference — same
//        model weights (A), NEW inputs (B) — is a different ic and settles
//        FULL credit every time.
//   [S3] the submit gate over the REAL serve_request: identical content
//        in-flight is a 409 duplicate_inflight BEFORE a work id is consumed
//        (nothing extra queued); content already settled is a 409
//        duplicate_work naming the first work_id; fresh content queues
//        normally (201-level flow untouched).
//   [S4] the pool audit: a pool carrying the same content under different
//        work ids REPORTS content_dupes (never silent) — while honest claims
//        still pass the aggregate verdict, because a duplicate is an
//        economics event, not a forgery.
//
// ONE process, the REAL serve_request over a socketpair — the exact bytes an
// external operator sees. Honest boundary: node-LOCAL dedup (the registry is
// process-persistent, not fleet-replicated — the cross-node scope is the
// threat model's documented gap, docs/POUW_THREAT_MODEL.md).
#include <hsma/explorer.hpp>
#include <hsma/usefulwork.hpp>
#include <hsma/verifier.hpp>
#include <hsma/fe.hpp>
#include <hsma/pouw.hpp>
#include <hsma/sha256.hpp>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>
#include <map>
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
static std::string hex32(const std::array<std::uint8_t, 32>& b) { return hex(std::vector<std::uint8_t>(b.begin(), b.end())); }

// ---- S3 harness: one HTTP exchange against the REAL serve_request ----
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
static std::string status_of(const std::string& resp) {
    return resp.substr(0, resp.find("\r\n"));
}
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
// hex-encode n*n field elements the way the wire contract demands
static std::string mat_hex(unsigned n, std::uint64_t salt) {
    std::string h;
    for (unsigned k = 0; k < n * n; ++k) {
        auto b = canon(fp::fe_from_u64(salt + k));
        h += hex(b);
    }
    return h;
}

int main() {
    std::printf("== step74: duplicate-work resistance (DEF-426) ==\n");

    // ---------- S1: the canonical workload identity ----------
    {
        std::array<std::uint8_t, 32> ic_a{}, ic_b{};
        for (int k = 0; k < 32; ++k) { ic_a[k] = (std::uint8_t)k; ic_b[k] = (std::uint8_t)(k + 1); }
        const auto cid1a = usefulwork::content_identity(65, ic_a);
        const auto cid1b = usefulwork::content_identity(65, ic_a);
        CHECK(cid1a == cid1b, "content_identity is deterministic");
        CHECK(usefulwork::content_identity(66, ic_a) != cid1a,
              "different shape (n) -> different identity");
        CHECK(usefulwork::content_identity(65, ic_b) != cid1a,
              "different inputs (ic) -> different identity");
        CHECK(cid1a != usefulwork::ContentId{}, "identity is never the zero digest");

        // the pure-Python mirror (what an independent auditor computes with
        // hashlib):  sha256(b"HSMA/POUW/WORK-CONTENT/v1" + le32(n) + ic)
        const std::string expect =
            "f1afa00a44857f7a246d113a85c0638b7c93bd81ee284c27ea63a9e158c4f61f";
        CHECK(hex32(cid1a) == expect,
              "content identity matches the pure-Python mirror (n=65, ic=00..1f)");

        std::array<std::uint8_t, 32> ic_ff; ic_ff.fill(0xff);
        const std::string expect8 =
            "23ea28ec52d128e54ae015b6aed0184907e9a4dccc597d05c17d5c64f360b0c9";
        CHECK(hex32(usefulwork::content_identity(8, ic_ff)) == expect8,
              "content identity matches the pure-Python mirror (n=8, ic=ff..ff)");
    }

    // ---------- S2: the composed settlement law ----------
    {
        // two DIFFERENT input pairs with the same shape, and a duplicate pair
        std::vector<fp::fe> A(65 * 65), B(65 * 65), B2(65 * 65);
        for (std::size_t k = 0; k < A.size(); ++k) {
            A[k] = fp::fe_from_u64(7 * k + 3);
            B[k] = fp::fe_from_u64(2 * k + 11);
            B2[k] = fp::fe_from_u64(2 * k + 12);   // legitimate NEW inference input
        }
        auto ic_of = [](const std::vector<fp::fe>& X, const std::vector<fp::fe>& Y) {
            std::vector<std::uint8_t> cat(X.size() * 64);
            for (std::size_t k = 0; k < X.size(); ++k) {
                auto a = canon(X[k]); auto b = canon(Y[k]);
                std::memcpy(cat.data() + k * 32, a.data(), 32);
                std::memcpy(cat.data() + X.size() * 32 + k * 32, b.data(), 32);
            }
            std::array<std::uint8_t, 32> h{};
            digest::sha256(cat.data(), cat.size(), h.data());
            return h;
        };
        const auto ic_dup  = ic_of(A, B);
        const auto ic_new  = ic_of(A, B2);   // same model weights (A), new inputs (B2)
        CHECK(ic_dup != ic_new, "new inference input -> different content identity");

        std::map<std::uint64_t, std::uint64_t> settled;             // per-epoch (the node clears it)
        std::map<usefulwork::ContentId, std::uint64_t> content;     // process-persistent (DEF-426)

        const std::size_t nn = 65 * 65;
        const std::uint64_t w1 = usefulwork::settle_claim(settled, content, 101, ic_dup, true, 65, nn, nn, nn);
        CHECK(w1 > 0, "first verified claim of new content settles full credit");
        CHECK(content[usefulwork::content_identity(65, ic_dup)] == 101,
              "the registry names the FIRST work_id that took the credit");

        // the audit's exact attack: SAME matrices, FRESH work id
        const std::uint64_t w2 = usefulwork::settle_claim(settled, content, 102, ic_dup, true, 65, nn, nn, nn);
        CHECK(w2 == 0, "identical content under a fresh work_id settles ZERO (DEF-426)");
        CHECK(settled.size() == 1, "the ledger grew by nothing");
        CHECK(content[usefulwork::content_identity(65, ic_dup)] == 101,
              "first verified claim keeps the credit");

        // the cross-epoch replay: the node clears the PER-EPOCH map at the
        // ceremony reset; the content registry must NOT care
        settled.clear();
        const std::uint64_t w3 = usefulwork::settle_claim(settled, content, 101, ic_dup, true, 65, nn, nn, nn);
        CHECK(w3 == 0, "SAME work_id + same content in a LATER epoch (epoch map cleared) still settles ZERO");
        const std::uint64_t w4 = usefulwork::settle_claim(settled, content, 103, ic_dup, true, 65, nn, nn, nn);
        CHECK(w4 == 0, "fresh work_id + same content in a LATER epoch still settles ZERO");

        // a failed proof must NOT burn the identity
        const std::uint64_t w5 = usefulwork::settle_claim(settled, content, 104, ic_new, false, 65, nn, nn, nn);
        CHECK(w5 == 0, "unverified proof settles zero");
        CHECK(content.count(usefulwork::content_identity(65, ic_new)) == 0,
              "a FAILED proof does not burn the content identity (retry stays possible)");
        const std::uint64_t w6 = usefulwork::settle_claim(settled, content, 104, ic_new, true, 65, nn, nn, nn);
        CHECK(w6 > 0, "the retried VERIFIED claim settles full credit");

        // legitimate repeated inference: same weights (A), new inputs (B2),
        // again and again — every distinct ic settles
        std::vector<fp::fe> B3(65 * 65);
        for (std::size_t k = 0; k < B3.size(); ++k) B3[k] = fp::fe_from_u64(2 * k + 13);
        const auto ic_n2 = ic_of(A, B3);
        const std::uint64_t w7 = usefulwork::settle_claim(settled, content, 105, ic_n2, true, 65, nn, nn, nn);
        CHECK(w7 > 0, "legitimate repeated inference (new inputs) settles FULL credit");

        // the band law is unchanged
        std::array<std::uint8_t, 32> ic_any{}; ic_any.fill(0x5a);
        CHECK(usefulwork::settle_claim(settled, content, 106, ic_any, true, 64, 64 * 64, 64 * 64, 64 * 64) == 0,
              "n<=64 is outside the claim band (unchanged)");
        CHECK(usefulwork::settle_claim(settled, content, 107, ic_any, true, 257, 257 * 257, 257 * 257, 257 * 257) == 0,
              "n>256 is outside the claim band (unchanged)");
        CHECK(content.count(usefulwork::content_identity(64, ic_any)) == 0,
              "out-of-band claims never touch the content registry");
    }

    // ---------- S3: the submit gate over the REAL serve_request ----------
    {
        explorer::g_work_queue.clear();
        explorer::g_work_done.clear();
        explorer::g_content_settled.clear();

        const unsigned n = 8;   // the fleet band: no band gate in the way
        const std::string a_hex = mat_hex(n, 1000), b_hex = mat_hex(n, 5000);
        const std::string body = "{\"n\":" + std::to_string(n) + ",\"a\":\"" + a_hex
                               + "\",\"b\":\"" + b_hex + "\"}";

        // fresh content: queues normally
        const std::string r1 = http_call(post(body));
        CHECK(status_of(r1).find("200") != std::string::npos,
              "fresh content queues normally");
        std::string wid_s;
        CHECK(json_field(body_of(r1), "work_id", wid_s), "fresh submit carries work_id");
        CHECK(explorer::g_work_queue.size() == 1, "exactly ONE work item queued");

        // the SAME content again while the first is in-flight: 409, nothing queued
        const std::string r2 = http_call(post(body));
        CHECK(status_of(r2).find("409") != std::string::npos,
              "identical in-flight content is a 409 Conflict");
        std::string err2, cid2, first2;
        CHECK(json_field(body_of(r2), "error", err2)
              && err2.find("duplicate_inflight") != std::string::npos,
              "the in-flight duplicate names itself");
        CHECK(json_field(body_of(r2), "content_identity", cid2)
              && cid2.size() == 64,
              "the 409 carries the canonical content identity");
        CHECK(json_field(body_of(r2), "first_work_id", first2) && first2 == wid_s,
              "the in-flight 409 names the twin's work_id");
        CHECK(explorer::g_work_queue.size() == 1,
              "the duplicate NEVER became a work item (no id consumed)");

        // content already SETTLED: simulate the settlement site's write, then
        // submit the same bytes again — 409 duplicate_work with first_work_id
        // recompute the exact ic the node bound at ingestion (le(A)||le(B))
        std::vector<std::uint8_t> cat((std::size_t)n * n * 64);
        {
            const auto A3 = explorer::g_work_queue[0].A_in;
            const auto B3 = explorer::g_work_queue[0].B_in;
            for (std::size_t k = 0; k < A3.size(); ++k) {
                auto a = canon(A3[k]); auto b = canon(B3[k]);
                std::memcpy(cat.data() + k * 32, a.data(), 32);
                std::memcpy(cat.data() + A3.size() * 32 + k * 32, b.data(), 32);
            }
        }
        std::array<std::uint8_t, 32> ic_real{};
        digest::sha256(cat.data(), cat.size(), ic_real.data());
        const auto cid = usefulwork::content_identity(n, ic_real);
        CHECK(hex32(cid) == cid2,
              "the 409's identity matches the auditor's own derivation");
        explorer::g_content_settled[cid] = 555555;   // the settlement site wrote it
        const std::string r3 = http_call(post(body));
        CHECK(status_of(r3).find("409") != std::string::npos,
              "already-SETTLED content is a 409 Conflict");
        std::string err3, first3;
        CHECK(json_field(body_of(r3), "error", err3)
              && err3.find("duplicate_work") != std::string::npos,
              "the settled duplicate names itself");
        CHECK(json_field(body_of(r3), "first_work_id", first3) && first3 == "555555",
              "the settled 409 names the FIRST work_id that took the credit");
        CHECK(explorer::g_work_queue.size() == 1, "still exactly one work item");

        // fresh DIFFERENT content on the same node: unaffected
        const std::string body_new = "{\"n\":" + std::to_string(n) + ",\"a\":\"" + mat_hex(n, 9000)
                                   + "\",\"b\":\"" + b_hex + "\"}";
        const std::string r4 = http_call(post(body_new));
        CHECK(status_of(r4).find("200") != std::string::npos,
              "fresh DIFFERENT content queues normally");
        CHECK(explorer::g_work_queue.size() == 2, "the new content became a work item");

        explorer::g_work_queue.clear();
        explorer::g_work_done.clear();
        explorer::g_content_settled.clear();
    }

    // ---------- S4: the pool audit REPORTS duplicates ----------
    {
        // two claim payloads, different work ids, SAME content (same
        // ic / n / result prefix) — the exact fold-site derivation
        explorer::WorkItem w1{}, w2{};
        w1.id = 901; w2.id = 902;
        w1.n = w2.n = 65;
        w1.has_inputs = w2.has_inputs = true;
        std::array<std::uint8_t, 32> ic{};
        for (int k = 0; k < 32; ++k) ic[k] = (std::uint8_t)(0x40 + k);
        w1.ic = w2.ic = ic;
        w1.result_bytes.assign(65 * 65 * 32, 0xAB);
        w2.result_bytes = w1.result_bytes;
        std::map<std::uint64_t, explorer::WorkItem> done;
        done[901] = w1; done[902] = w2;

        auto payload_of = [](const explorer::WorkItem& w) {
            std::vector<std::uint8_t> mat;
            auto put64 = [&](std::uint64_t v) {
                for (int b = 0; b < 8; ++b) mat.push_back((std::uint8_t)(v >> (8 * b))); };
            put64(w.id); put64(w.n);
            for (auto b : w.ic) mat.push_back(b);
            if (!w.result_bytes.empty())
                mat.insert(mat.end(), w.result_bytes.begin(), w.result_bytes.begin() + 32);
            std::vector<std::uint8_t> pl(32);
            digest::sha256(mat.data(), mat.size(), pl.data());
            auto put64b = [&](std::uint64_t v) {
                for (int b = 0; b < 8; ++b) pl.push_back((std::uint8_t)(v >> (8 * b))); };
            put64b(w.id);
            pl.push_back((std::uint8_t)(w.n >> 8)); pl.push_back((std::uint8_t)(w.n & 0xFF));
            pl.push_back(0xC1);
            return pl;
        };
        std::vector<std::vector<std::uint8_t>> pool{ payload_of(w1), payload_of(w2) };

        const auto out = verifier::verify_pool(pool, done);
        CHECK(out.pool == 2, "the pool saw both claims");
        CHECK(out.tier1_ok == 2 && out.tier1_bad == 0,
              "both claim identities are honest (a dupe is not a forgery)");
        CHECK(out.content_dupes == 1,
              "the pool REPORTS the duplicate content (never silent)");
        CHECK(out.pass, "honest-but-uncredited duplicates do not fail the aggregate verdict");

        // a clean pool: content_dupes == 0
        explorer::WorkItem w3{};
        w3.id = 903; w3.n = 65; w3.has_inputs = true;
        std::array<std::uint8_t, 32> ic3{};
        for (int k = 0; k < 32; ++k) ic3[k] = (std::uint8_t)(0x60 + k);
        w3.ic = ic3;
        w3.result_bytes.assign(65 * 65 * 32, 0xCD);
        done[903] = w3;
        std::vector<std::vector<std::uint8_t>> pool2{ payload_of(w1), payload_of(w3) };
        const auto out2 = verifier::verify_pool(pool2, done);
        CHECK(out2.content_dupes == 0, "distinct content in the pool reports zero dupes");
        CHECK(out2.pass && out2.tier1_ok == 2, "the clean pool passes");
    }

    if (fails == 0)
        std::printf("step74: ALL CHECKS PASSED — duplicate work cannot earn credit twice\n"
                    "  (content law, submit gate, pool audit; legitimate new inference unaffected)\n");
    else
        std::printf("step74: %d CHECK(S) FAILED\n", fails);
    return fails == 0 ? 0 : 1;
}
