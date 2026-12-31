// HSMA :: test_step89 - P23 (DEF-464/465): THE LARGE-CLAIM DELIVERY.
// The 256 ceiling was four stacked limits, none mathematical. This test pins
// the opt-in laws that lift them, fail-closed at every edge:
//   [S1] the band: --claim-n-max admits n above 256 and refuses n above the
//        band; the default band (256) is unchanged and its error text is
//        unchanged (CA-R398)
//   [S2] file delivery (a_file/b_file/c_file/proof_file) queues a claim whose
//        ingested bytes, input commitment and delivered proof are the caller's
//        files — identical to what the hex path would have produced
//   [S3] file registration (weights_file / batch_files) yields the SAME
//        content ids as hex registration (the identity is the content)
//   [S4] refusals, each a real 400 with no work id consumed: a path separator,
//        "..", a missing file, a *_file member without --large-claim-dir, a
//        hex member AND a file member for the same operand, a wrong-size file
#include <hsma/explorer.hpp>
#include <hsma/pouw.hpp>
#include <hsma/pouw/gemm_backend.hpp>
#include <hsma/proofserde.hpp>
#include <hsma/fe.hpp>
#include <hsma/sha256.hpp>
#include <hsma/usefulwork.hpp>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
using namespace hsma;

static int fails = 0;
#define CHECK(cond, msg) do { if (!(cond)) { \
    std::printf("FAIL: %s (line %d)\n", msg, __LINE__); ++fails; } } while (0)

static std::string http_call(const std::string& req) {
    explorer::g_rate_limit.clear();        // one operator, many requests: the limiter is not under test
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return "SOCKETPAIR FAIL";
    {   struct timeval tv{.tv_sec = 30, .tv_usec = 0};
        setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)); }
    std::thread writer([&sv, &req] {
        std::size_t off = 0;
        while (off < req.size()) {
            const ssize_t w = write(sv[1], req.data() + off, req.size() - off);
            if (w <= 0) break;
            off += (std::size_t)w;
        }
        shutdown(sv[1], SHUT_WR);
    });
    explorer::serve_request(sv[0], explorer::NodeState{});
    std::string resp; char buf[8192]; ssize_t r;
    while ((r = read(sv[1], buf, sizeof(buf))) > 0) resp.append(buf, (std::size_t)r);
    writer.join();
    close(sv[1]);
    return resp;
}
static std::string body_of(const std::string& resp) {
    const auto p = resp.find("\r\n\r\n");
    return (p == std::string::npos) ? std::string{} : resp.substr(p + 4);
}
static std::string status_of(const std::string& resp) { return resp.substr(0, resp.find("\r\n")); }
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
static std::string post(const std::string& path, const std::string& body) {
    return "POST " + path + " HTTP/1.1\r\nHost: t\r\n"
           "Authorization: Bearer hsma_founder_testnet_key\r\n"
           "Content-Type: application/json\r\n"
           "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
}
static std::vector<std::uint8_t> mat_bytes(unsigned n, std::uint64_t salt) {
    std::vector<std::uint8_t> out((std::size_t)n * n * 32);
    for (unsigned k = 0; k < n * n; ++k) {
        std::byte b[32]; fp::fe_to_le_bytes(fp::fe_from_u64(salt + k), b);
        std::memcpy(out.data() + (std::size_t)k * 32, b, 32);
    }
    return out;
}
static std::string hex(const std::vector<std::uint8_t>& b) {
    static const char* d = "0123456789abcdef";
    std::string s; for (auto v : b) { s += d[v >> 4]; s += d[v & 15]; } return s;
}
static void put(const std::filesystem::path& p, const std::vector<std::uint8_t>& b) {
    FILE* f = std::fopen(p.string().c_str(), "wb");
    if (!f) { std::printf("FAIL: cannot write %s\n", p.string().c_str()); ++fails; return; }
    std::fwrite(b.data(), 1, b.size(), f); std::fclose(f);
}

int main() {
    setenv("HSMA_TESTNET_CPU_FOLD", "1", 1);           // the operator's opt-in for n > 64 on a CPU node
    std::printf("== step89: P23 the large-claim delivery (DEF-464/465) ==\n");
    const std::filesystem::path dir = std::filesystem::temp_directory_path()
                                    / ("hsma_step89_" + std::to_string((long)getpid()));
    std::filesystem::create_directories(dir);
    const unsigned n = 96;                              // above the 64 fleet rung, inside the old 256 band
    const auto A = mat_bytes(n, 1), B = mat_bytes(n, 100000);
    put(dir / "a.bin", A); put(dir / "b.bin", B);
    // the honest product + proof (the worker's job), written as the files a worker would deliver
    std::vector<fp::fe> fa(n * n), fb(n * n), fc(n * n);
    for (unsigned k = 0; k < n * n; ++k) {
        fa[k] = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(A.data() + 32u * k)).value;
        fb[k] = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(B.data() + 32u * k)).value;
    }
    pouw::gemm(fa.data(), fb.data(), fc.data(), n);
    const auto P = pouw::prove_gemm_v2(fa, fb, fc, n, n, n);
    CHECK(pouw::verify_gemm_v2(P, fa, fb, fc), "the in-test worker's proof verifies");
    {   std::vector<std::uint8_t> cbytes((std::size_t)n * n * 32);
        for (unsigned k = 0; k < n * n; ++k) fp::fe_to_le_bytes(fc[k], reinterpret_cast<std::byte*>(cbytes.data() + 32u * k));
        put(dir / "c.bin", cbytes);
    }
    put(dir / "proof.bin", proofserde::serialize_gemm_proof_v2(P));

    explorer::g_demand_policy = "strict";
    explorer::g_verify_mode = "recompute";           // S1 exercises the band alone (a bare submit needs no proof here)
    const std::string dir_s = dir.string();
    auto reset_registries = [] {
        explorer::g_work_queue.clear(); explorer::g_work_done.clear();
        explorer::g_content_settled.clear(); explorer::g_content_settled_v2.clear();
        explorer::g_demand_models.clear(); explorer::g_demand_datasets.clear();
    };

    // ---------- S1: the band ----------
    explorer::g_claim_n_max = 256;
    explorer::g_large_claim_dir.clear();
    {   reset_registries();
        const std::string r = http_call(post("/submit_gemm", "{\"n\":512}"));
        CHECK(status_of(r).find("400") != std::string::npos, "default band: n=512 is refused");
        CHECK(body_of(r).find("n>256 commit-then-deliver 6.11c is not implemented") != std::string::npos,
              "default band: the historical error text is unchanged");
        explorer::g_claim_n_max = 512;
        const std::string r2 = http_call(post("/submit_gemm", "{\"n\":512}"));
        CHECK(status_of(r2).find("200") != std::string::npos, "band raised to 512: n=512 is admitted");
        const std::string r3 = http_call(post("/submit_gemm", "{\"n\":513}"));
        CHECK(status_of(r3).find("400") != std::string::npos, "band raised to 512: n=513 is still refused");
        std::string mx;
        CHECK(json_field(body_of(r3), "max_direct", mx) && mx == "512", "the refusal names the operator's band");
    }
    explorer::g_claim_n_max = 512;
    usefulwork::g_claim_n_max_runtime = 512;           // the node's --claim-n-max sets both

    explorer::g_verify_mode = "external-proof";      // a delivered c/proof is refused on a recompute node (CA-R405)

    // ---------- S3: file registration == hex registration ----------
    std::string mc, dc;
    {   reset_registries();
        const std::string rh = http_call(post("/register_model", "{\"n\":" + std::to_string(n) + ",\"weights\":\"" + hex(A) + "\"}"));
        const std::string rf = http_call(post("/register_model", "{\"n\":" + std::to_string(n) + ",\"weights_file\":\"a.bin\"}"));
        CHECK(status_of(rh).find("200") != std::string::npos, "hex model registration is a 200");
        CHECK(status_of(rf).find("400") != std::string::npos, "weights_file WITHOUT --large-claim-dir is a 400");
        explorer::g_large_claim_dir = dir_s;
        const std::string rf2 = http_call(post("/register_model", "{\"n\":" + std::to_string(n) + ",\"weights_file\":\"a.bin\"}"));
        CHECK(status_of(rf2).find("200") != std::string::npos, "weights_file with --large-claim-dir is a 200");
        std::string mc_hex, mc_file;
        CHECK(json_field(body_of(rh), "model_cid", mc_hex) && json_field(body_of(rf2), "model_cid", mc_file) && mc_hex == mc_file,
              "weights_file and weights give the SAME model_cid");
        mc = mc_hex;
        const std::string rdh = http_call(post("/register_dataset", "{\"n\":" + std::to_string(n) + ",\"batches\":[\"" + hex(B) + "\"]}"));
        const std::string rdf = http_call(post("/register_dataset", "{\"n\":" + std::to_string(n) + ",\"batch_files\":[\"b.bin\"]}"));
        CHECK(status_of(rdh).find("200") != std::string::npos && status_of(rdf).find("200") != std::string::npos,
              "hex and file dataset registrations are 200s");
        std::string dc_hex, dc_file;
        CHECK(json_field(body_of(rdh), "dataset_cid", dc_hex) && json_field(body_of(rdf), "dataset_cid", dc_file) && dc_hex == dc_file,
              "batch_files and batches give the SAME dataset_cid");
        dc = dc_hex;
        const std::string rmix = http_call(post("/register_model", "{\"n\":96,\"weights\":\"" + hex(A) + "\",\"weights_file\":\"a.bin\"}"));
        CHECK(status_of(rmix).find("400") != std::string::npos && body_of(rmix).find("ambiguous") != std::string::npos,
              "weights AND weights_file is an ambiguous 400");
        const std::string rtrav = http_call(post("/register_model", "{\"n\":96,\"weights_file\":\"../etc/passwd\"}"));
        CHECK(status_of(rtrav).find("400") != std::string::npos && body_of(rtrav).find("plain file name") != std::string::npos,
              "a traversal name is a 400 naming the plain-name law");
    }

    // ---------- S2: the file-delivered claim ----------
    const std::string demand = ",\"model_cid\":\"" + mc + "\",\"dataset_cid\":\"" + dc + "\",\"batch_index\":0";
    {   reset_registries();
        // re-register (the registries were cleared) by file
        http_call(post("/register_model", "{\"n\":96,\"weights_file\":\"a.bin\"}"));
        http_call(post("/register_dataset", "{\"n\":96,\"batch_files\":[\"b.bin\"]}"));
        const std::string body = "{\"n\":96,\"a_file\":\"a.bin\",\"b_file\":\"b.bin\",\"c_file\":\"c.bin\",\"proof_file\":\"proof.bin\"" + demand + "}";
        const std::string r = http_call(post("/submit_gemm", body));
        CHECK(status_of(r).find("200") != std::string::npos, "a file-delivered claim is queued");
        std::string wid;
        CHECK(json_field(body_of(r), "work_id", wid), "the response carries a work id");
        CHECK(body_of(r).find("cpu-fold-band") != std::string::npos, "the response says the claim rides the CPU-fold band");
        CHECK(explorer::g_work_queue.size() == 1, "exactly one work item was queued");
        if (explorer::g_work_queue.size() == 1) {
            const auto& w = explorer::g_work_queue.back();
            CHECK(w.has_inputs && w.A_in.size() == (std::size_t)n * n && w.B_in.size() == (std::size_t)n * n,
                  "the queued work carries the file's a/b");
            std::vector<std::uint8_t> cat(A.size() + B.size());
            std::memcpy(cat.data(), A.data(), A.size()); std::memcpy(cat.data() + A.size(), B.data(), B.size());
            std::uint8_t h[32]; digest::sha256(cat.data(), cat.size(), h);
            CHECK(std::memcmp(h, w.ic.data(), 32) == 0, "the input commitment is SHA256(a||b) of the delivered bytes");
            CHECK(w.ext_proof && w.C_in.size() == (std::size_t)n * n && !w.proof_blob.empty(),
                  "the delivered c and proof are on the record");
        }
    }

    // ---------- S4: refusals ----------
    {   reset_registries();
        http_call(post("/register_model", "{\"n\":96,\"weights_file\":\"a.bin\"}"));
        http_call(post("/register_dataset", "{\"n\":96,\"batch_files\":[\"b.bin\"]}"));
        auto refuse = [&](const std::string& member, const char* law_word) {
            const std::string body = "{\"n\":96,\"" + member + "\",\"b_file\":\"b.bin\",\"c_file\":\"c.bin\",\"proof_file\":\"proof.bin\"" + demand + "}";
            const std::string r = http_call(post("/submit_gemm", body));
            const bool ok = status_of(r).find("400") != std::string::npos && body_of(r).find(law_word) != std::string::npos;
            CHECK(ok, (member + " -> 400 naming " + law_word).c_str());
        };
        refuse("a_file\":\"../a.bin", "plain file name");
        refuse("a_file\":\"sub/a.bin", "plain file name");
        refuse("a_file\":\"missing.bin", "cannot be opened");
        refuse("a_file\":\"a.bin\",\"a\":\"00", "ambiguous");
        put(dir / "short.bin", std::vector<std::uint8_t>(100, 1));
        {   const std::string body = "{\"n\":96,\"a_file\":\"short.bin\",\"b_file\":\"b.bin\",\"c_file\":\"c.bin\",\"proof_file\":\"proof.bin\"" + demand + "}";
            const std::string r = http_call(post("/submit_gemm", body));
            CHECK(status_of(r).find("400") != std::string::npos, "a wrong-size a file is a 400");
        }
        CHECK(explorer::g_work_queue.empty(), "no refused delivery consumed a work id");
        // without the flag, a *_file member is refused even though the files exist
        explorer::g_large_claim_dir.clear();
        {   const std::string body = "{\"n\":96,\"a_file\":\"a.bin\",\"b_file\":\"b.bin\",\"c_file\":\"c.bin\",\"proof_file\":\"proof.bin\"}";
            const std::string r = http_call(post("/submit_gemm", body));
            CHECK(status_of(r).find("400") != std::string::npos && body_of(r).find("requires --large-claim-dir") != std::string::npos,
                  "a *_file member without --large-claim-dir is a 400 naming the flag");
        }
    }

    std::filesystem::remove_all(dir);
    explorer::g_claim_n_max = 256;
    explorer::g_large_claim_dir.clear();
    explorer::g_verify_mode = "recompute";
    std::printf(fails ? "== step89: %d FAILURE(S) ==\n" : "== step89: PASS ==\n", fails);
    return fails ? 1 : 0;
}
