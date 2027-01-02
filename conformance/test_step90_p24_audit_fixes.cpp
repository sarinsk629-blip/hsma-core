// HSMA :: test_step90 - P24 Audit & Soundness Conformance (TDD regressions).
// Pins mathematically proven and Docker-reproduced defects:
//   [S1] WHIR pi_E soundness & wire safety:
//        - wrap_verify rejects OOD forgery (zero-witness T2 with forged ood[])
//        - wrap_verify rejects scaled-witness T2 (g = 2*f vs ood of f: T2.claims[0] != sum w_j * ood_j)
//        - wrap_verify rejects degree confusion (T1.d != 1 or T2.d != 2)
//        - wire_decode rejects 32-bit nv=0xFFFFFFFF overflow & oversized nv before allocation
//        - honest wrap_open + wire_encode/wire_decode round-trip remains bit-identical
//   [S2] Sum-check / PCS nv=0 sentinel & arity safety + proofserde k in {1, 2} completeness:
//        - verify_gemm_v2 rejects coordinated forged output C' != A*B at inner=1 (nv=0 sentinel collision)
//        - sc::verify, pcs::verify, pcs::verify_at reject empty/malformed arity or invalid degree
//        - proofserde::parse_gemm_proof_v2 accepts honest serialized proofs for inner=1 (nv=0) and inner=2 (nv=1)
//   [S3] P23 large-claim file delivery security, RFC-8259 whitespace & JSON grammar:
//        - /register_dataset batch_files refusals emit valid quoted RFC-8259 JSON
//        - read_claim_file refuses symlinks escaping --large-claim-dir and files exceeding max_bytes
//        - /submit_gemm, /register_model, /register_dataset accept valid whitespace before ':' in *_file members
//   [S4] Verifier audit pool duplicate detection above n=256:
//        - verifier::verify_pool counts content_dupes across the full active in_claim_band(n)
#include <hsma/whir.hpp>
#include <hsma/pcs.hpp>
#include <hsma/sumcheck.hpp>
#include <hsma/pouw.hpp>
#include <hsma/pouw/gemm_backend.hpp>
#include <hsma/proofserde.hpp>
#include <hsma/explorer.hpp>
#include <hsma/verifier.hpp>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <new>
#include <string>
#include <vector>
#include <sys/resource.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace hsma;

static int fails = 0;
#define CHECK(cond, msg) do { if (!(cond)) { \
    std::printf("FAIL: %s (line %d)\n", msg, __LINE__); ++fails; } } while (0)

static std::string http_call(const std::string& req) {
    explorer::g_rate_limit.clear();
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return "SOCKETPAIR FAIL";
    {
        struct timeval tv{.tv_sec = 30, .tv_usec = 0};
        setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }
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
static std::string post(const std::string& path, const std::string& body) {
    return "POST " + path + " HTTP/1.1\r\nHost: t\r\n"
           "Authorization: Bearer hsma_founder_testnet_key\r\n"
           "Content-Type: application/json\r\n"
           "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
}

int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::printf("== step90: P24 audit soundness, parser, file-delivery & pool regressions ==\n");

    // ---------- S1: WHIR soundness & wire safety ----------
    {
        const unsigned nv = 4;
        std::vector<fp::fe> evals(1u << nv);
        for (unsigned i = 0; i < evals.size(); ++i) evals[i] = fp::fe_from_u64(i * 19 + 5);
        const whir::Proof honest = whir::wrap_open(evals);
        unsigned st = 99;
        CHECK(whir::wrap_verify(honest, nv, pcs::commit(evals), &st) && st == 0, "honest WHIR proof verifies");
        const auto wire = whir::wire_encode(honest);
        whir::Proof decoded{};
        CHECK(whir::wire_decode(wire.data(), wire.size(), decoded) && whir::wrap_verify(decoded, nv, pcs::commit(evals), &st) && st == 0,
              "honest WHIR wire round-trip verifies");

        // Zero-witness T2 forgery with arbitrary forged OOD claims
        whir::Proof forged = honest;
        for (unsigned j = 0; j < whir::K_OOD; ++j)
            forged.ood[j] = fp::fe_add(honest.ood[j], fp::fe_from_u64(0xDEAD0000ull + j));
        {
            fp::Sponge sp(dom::Dom::HSM_SUMCHECK_v1);
            for (unsigned j = 0; j < whir::K_OOD; ++j) sp.absorb(forged.ood[j]);
            forged.ood_commit = sp.squeeze();
        }
        std::byte cb[32], ob[32];
        fp::fe_to_le_bytes(forged.C, cb);
        fp::fe_to_le_bytes(forged.ood_commit, ob);
        const auto r2 = pcs::derive_points(forged.C2, nv);
        fp::fe fbv = fp::fe_zero();
        for (unsigned j = 0; j < whir::K_OOD; ++j) {
            std::vector<fp::fe> tj;
            for (unsigned w2 = 0; w2 < nv; ++w2) {
                char lab[48]; std::snprintf(lab, sizeof(lab), "HSMA_WHIR_TAU|%u|%u", j, w2);
                std::uint8_t dg[32]; whir::sha_cat(lab, cb, dg);
                tj.push_back(whir::digest_scalar(dg));
            }
            char lab2[48]; std::snprintf(lab2, sizeof(lab2), "HSMA_WHIR_W|%u", j);
            std::uint8_t dg2[32]; whir::sha_cat(lab2, ob, dg2);
            fbv = fp::fe_add(fbv, fp::fe_mul(whir::digest_scalar(dg2), whir::eq_point(tj, r2)));
        }
        forged.T2.nv = nv; forged.T2.d = 2;
        forged.T2.claims.assign(nv + 1, fp::fe_zero());
        forged.T2.evals.assign(nv, {fp::fe_zero(), fp::fe_zero(), fp::fe_zero()});
        forged.T2.fa = fp::fe_zero(); forged.T2.fb = fbv;
        CHECK(!whir::wrap_verify(forged, nv, pcs::commit(evals), &st), "WHIR wrap_verify rejects zero-witness OOD forgery");

        // Scaled-witness T2 forgery (g = 2*f vs honest ood of f: T2 is internally valid d=2 opening, but T2.claims[0] != sum w_j*ood_j)
        {
            whir::Proof scaled = honest;
            std::vector<fp::fe> evals2(evals.size());
            for (std::size_t i = 0; i < evals.size(); ++i) evals2[i] = fp::fe_add(evals[i], evals[i]);
            std::vector<fp::fe> Wbar(evals.size(), fp::fe_zero());
            for (unsigned j = 0; j < whir::K_OOD; ++j) {
                char lab2[48]; std::snprintf(lab2, sizeof(lab2), "HSMA_WHIR_W|%u", j);
                std::byte ob_h[32]; fp::fe_to_le_bytes(honest.ood_commit, ob_h);
                std::uint8_t dg2[32]; whir::sha_cat(lab2, ob_h, dg2);
                const fp::fe wj = whir::digest_scalar(dg2);
                const auto e = whir::eq_table(honest.tau[j]);
                for (std::size_t i = 0; i < Wbar.size(); ++i) Wbar[i] = fp::fe_add(Wbar[i], fp::fe_mul(wj, e[i]));
            }
            std::vector<fp::fe> corpus(evals2);
            corpus.insert(corpus.end(), Wbar.begin(), Wbar.end());
            scaled.C2 = pcs::commit(corpus);
            scaled.T2 = pcs::open_2(evals2, Wbar);
            CHECK(!whir::wrap_verify(scaled, nv, pcs::commit(evals), &st), "WHIR wrap_verify rejects T2 whose initial claim disagrees with sum w_j * ood_j");
        }

        // Degree-confusion forgery (T2.d = 1 or T1.d = 2)
        {
            whir::Proof deg = forged;
            deg.C2 = deg.C;
            const auto r2d = pcs::derive_points(deg.C2, nv);
            fp::fe fbvd = fp::fe_zero();
            for (unsigned j = 0; j < whir::K_OOD; ++j) {
                std::vector<fp::fe> tj;
                for (unsigned w2 = 0; w2 < nv; ++w2) {
                    char lab[48]; std::snprintf(lab, sizeof(lab), "HSMA_WHIR_TAU|%u|%u", j, w2);
                    std::uint8_t dg[32]; whir::sha_cat(lab, cb, dg);
                    tj.push_back(whir::digest_scalar(dg));
                }
                char lab2[48]; std::snprintf(lab2, sizeof(lab2), "HSMA_WHIR_W|%u", j);
                std::uint8_t dg2[32]; whir::sha_cat(lab2, ob, dg2);
                fbvd = fp::fe_add(fbvd, fp::fe_mul(whir::digest_scalar(dg2), whir::eq_point(tj, r2d)));
            }
            deg.T2 = deg.T1; // d = 1
            deg.T2.fb = fbvd;
            CHECK(!whir::wrap_verify(deg, nv, pcs::commit(evals), &st), "WHIR wrap_verify rejects T2 with degree d=1");

            whir::Proof deg1 = honest;
            deg1.T1.d = 2;
            CHECK(!whir::wrap_verify(deg1, nv, pcs::commit(evals), &st), "WHIR wrap_verify rejects T1 with degree d=2");
        }

        // 168-byte wire allocation bomb (nv = 0xFFFFFFFFu wraps nv+1 -> 0 in 32-bit unsigned)
        {
            std::vector<std::uint8_t> bomb(5 * 32 + 8, 0);
            bomb[160] = 0xFF; bomb[161] = 0xFF; bomb[162] = 0xFF; bomb[163] = 0xFF;
            bomb[164] = 1;
            struct rlimit old_lim{}, cap_lim{512ull * 1024ull * 1024ull, 512ull * 1024ull * 1024ull};
            getrlimit(RLIMIT_AS, &old_lim);
            setrlimit(RLIMIT_AS, &cap_lim);
            bool threw = false, ok_dec = true;
            try {
                whir::Proof Pb{};
                ok_dec = whir::wire_decode(bomb.data(), bomb.size(), Pb);
            } catch (const std::bad_alloc&) {
                threw = true;
            }
            setrlimit(RLIMIT_AS, &old_lim);
            CHECK(!threw && !ok_dec, "WHIR wire_decode refuses nv=0xFFFFFFFF without pre-allocation OOM");
        }
    }

    // ---------- S2: nv=0 sentinel soundness, arity checks & proofserde k in {1, 2} ----------
    {
        // Coordinated forged output at inner=1 (rows=4, cols=4, inner=1 => nv=0):
        // previously sc::verify returned 0u on claim mismatch, colliding with T.nv == 0u (ACCEPT)!
        const unsigned rows = 4, cols = 4, inner = 1;
        std::vector<fp::fe> A{fp::fe_from_u64(2), fp::fe_from_u64(3), fp::fe_from_u64(5), fp::fe_from_u64(7)};
        std::vector<fp::fe> B{fp::fe_from_u64(11), fp::fe_from_u64(13), fp::fe_from_u64(17), fp::fe_from_u64(19)};
        std::vector<fp::fe> C(rows * cols);
        for (unsigned i = 0; i < rows; ++i)
            for (unsigned j = 0; j < cols; ++j)
                C[i * cols + j] = fp::fe_mul(A[i], B[j]);

        const auto P_honest = pouw::prove_gemm_v2(A, B, C, rows, cols, inner);
        CHECK(pouw::verify_gemm_v2(P_honest, A, B, C), "honest outer-product (inner=1, nv=0) verifies");

        // Forged all-zero output C_fake != A*B with honest witness fold for A, B
        std::vector<fp::fe> C_fake(rows * cols, fp::fe_zero());
        pouw::GemmProofV2 P_forged{};
        P_forged.rows = rows; P_forged.cols = cols; P_forged.inner = inner;
        P_forged.comA = pouw::array_commit(A);
        P_forged.comB = pouw::array_commit(B);
        P_forged.comC = pouw::array_commit(C_fake);
        pouw::fs_challenges(P_forged.comA, P_forged.comB, P_forged.comC, rows, cols, inner, P_forged.gamma, P_forged.delta);
        P_forged.claim = pouw::claim_from_C(C_fake, rows, cols, P_forged.gamma, P_forged.delta);
        std::vector<fp::fe> a, b, ap, bp;
        pouw::fold_witness(A, B, rows, cols, inner, P_forged.gamma, P_forged.delta, a, b);
        pouw::pad_to(a, 0, ap); pouw::pad_to(b, 0, bp);
        P_forged.T = sc::prove_2(0, ap, bp);
        P_forged.O = pcs::open_2_at(ap, bp, P_forged.T.r);
        CHECK(!pouw::verify_gemm_v2(P_forged, A, B, C_fake),
              "CRITICAL: verify_gemm_v2 rejects forged output C' != A*B when inner=1 (nv=0)");

        // Empty / malformed arity structs must safely reject (never OOB read or collide with nv=0)
        sc::Transcript empty_t{};
        CHECK(sc::verify(empty_t, fp::fe_zero()) != empty_t.nv, "sc::verify rejects default-empty Transcript (nv=0)");
        pcs::Opening empty_o{};
        CHECK(pcs::verify(empty_o, fp::fe_zero()) != empty_o.nv, "pcs::verify rejects default-empty Opening (nv=0)");
        CHECK(pcs::verify_at(empty_o, fp::fe_zero(), {}) != empty_o.nv, "pcs::verify_at rejects default-empty Opening (nv=0)");

        // proofserde completeness for inner=1 (nv=0, 413 B) and inner=2 (nv=1, 701 B)
        {
            const auto blob1 = proofserde::serialize_gemm_proof_v2(P_honest);
            const auto pr1 = proofserde::parse_gemm_proof_v2(blob1);
            CHECK(pr1.ok && pouw::verify_gemm_v2(pr1.P, A, B, C),
                  "proofserde parses and verifies honest inner=1 (nv=0, 413 B) proof");

            std::vector<fp::fe> A2(4, fp::fe_from_u64(3)), B2(4, fp::fe_from_u64(5)), C2(4);
            pouw::gemm(A2.data(), B2.data(), C2.data(), 2);
            const auto P2 = pouw::prove_gemm_v2(A2, B2, C2, 2, 2, 2);
            const auto blob2 = proofserde::serialize_gemm_proof_v2(P2);
            const auto pr2 = proofserde::parse_gemm_proof_v2(blob2);
            CHECK(pr2.ok && pouw::verify_gemm_v2(pr2.P, A2, B2, C2),
                  "proofserde parses and verifies honest inner=2 (nv=1, 701 B) proof");
        }
    }

    // ---------- S3: P23 file delivery JSON grammar, symlink/size bounds & whitespace ----------
    {
        setenv("HSMA_TESTNET_CPU_FOLD", "1", 1);
        const auto dir = std::filesystem::temp_directory_path() / ("hsma_step90_" + std::to_string((long)getpid()));
        std::filesystem::create_directories(dir);
        explorer::g_large_claim_dir = dir.string();
        explorer::g_claim_n_max = 256;
        usefulwork::g_claim_n_max_runtime = 256;
        explorer::g_verify_mode = "external-proof";
        explorer::g_demand_policy = "open";
        explorer::g_work_queue.clear(); explorer::g_work_done.clear();

        // 3A: /register_dataset batch_files error must emit valid quoted JSON
        const std::string r_ds = http_call(post("/register_dataset", "{\"n\":96,\"batch_files\":[]}"));
        const std::string b_ds = body_of(r_ds);
        CHECK(status_of(r_ds).find("400") != std::string::npos, "empty batch_files is a 400");
        CHECK(b_ds.find("{\"error\":\"") == 0, "batch_files 400 body quotes the error string in valid RFC-8259 JSON");

        // 3B: read_claim_file refuses symlinks escaping --large-claim-dir
        const auto outside = std::filesystem::temp_directory_path() / ("hsma_outside_" + std::to_string((long)getpid()) + ".bin");
        {
            FILE* f = std::fopen(outside.string().c_str(), "wb");
            std::vector<std::uint8_t> d(32, 0x41);
            std::fwrite(d.data(), 1, d.size(), f);
            std::fclose(f);
        }
        std::error_code ec;
        std::filesystem::create_symlink(outside, dir / "escape.bin", ec);
        if (!ec) {
            std::vector<std::uint8_t> out;
            std::string why;
            CHECK(!explorer::read_claim_file("{\"a_file\":\"escape.bin\"}", "a_file", out, why) && out.empty(),
                  "read_claim_file refuses symlinks inside --large-claim-dir");
        }
        std::filesystem::remove(outside, ec);

        // 3C: RFC-8259 whitespace before ':' in *_file members works identically to compact JSON
        const unsigned n = 68;
        std::vector<fp::fe> fa(n * n, fp::fe_from_u64(2)), fb(n * n, fp::fe_from_u64(3)), fc(n * n);
        pouw::gemm(fa.data(), fb.data(), fc.data(), n);
        const auto P = pouw::prove_gemm_v2(fa, fb, fc, n, n, n);
        auto put_fe_file = [&](const char* name, const std::vector<fp::fe>& v) {
            std::vector<std::uint8_t> raw(v.size() * 32);
            for (std::size_t k = 0; k < v.size(); ++k) fp::fe_to_le_bytes(v[k], reinterpret_cast<std::byte*>(raw.data() + k * 32));
            FILE* f = std::fopen((dir / name).string().c_str(), "wb");
            std::fwrite(raw.data(), 1, raw.size(), f);
            std::fclose(f);
        };
        put_fe_file("a.bin", fa); put_fe_file("b.bin", fb); put_fe_file("c.bin", fc);
        {
            const auto pb = proofserde::serialize_gemm_proof_v2(P);
            FILE* f = std::fopen((dir / "proof.bin").string().c_str(), "wb");
            std::fwrite(pb.data(), 1, pb.size(), f);
            std::fclose(f);
        }
        const std::string r_ws = http_call(post("/submit_gemm",
            "{\"n\": 68, \"a_file\" : \"a.bin\", \"b_file\" : \"b.bin\", \"c_file\" : \"c.bin\", \"proof_file\" : \"proof.bin\"}"));
        CHECK(status_of(r_ws).find("200") != std::string::npos,
              "valid JSON with whitespace before ':' in *_file members is admitted (200)");

        // Mixed hex + file with whitespace before ':' is still refused as ambiguous
        const std::string r_mix_ws = http_call(post("/submit_gemm",
            "{\"n\": 68, \"a\":\"00\", \"a_file\" : \"a.bin\", \"b_file\" : \"b.bin\", \"c_file\" : \"c.bin\", \"proof_file\" : \"proof.bin\"}"));
        CHECK(status_of(r_mix_ws).find("400") != std::string::npos && body_of(r_mix_ws).find("ambiguous") != std::string::npos,
              "mixed hex + file with whitespace before ':' is still refused as ambiguous (400)");

        // Oversized file rejected before unbounded memory read
        {
            FILE* f = std::fopen((dir / "huge.bin").string().c_str(), "wb");
            std::vector<std::uint8_t> big((std::size_t)n * n * 32 + 4096, 0x01);
            std::fwrite(big.data(), 1, big.size(), f);
            std::fclose(f);
            std::vector<std::uint8_t> out;
            std::string why;
            CHECK(!explorer::read_claim_file("{\"a_file\":\"huge.bin\"}", "a_file", out, why, (std::size_t)n * n * 32) &&
                  out.empty() && why.find("exceeds allowed byte bound") != std::string::npos,
                  "read_claim_file rejects oversized file via stat bound before reading");
        }

        std::filesystem::remove_all(dir, ec);
        explorer::g_large_claim_dir.clear();
        explorer::g_verify_mode = "recompute";
        explorer::g_work_queue.clear();
    }

    // ---------- S4: verifier::verify_pool duplicate counting above n=256 ----------
    {
        usefulwork::g_claim_n_max_runtime = 1024;
        const unsigned n = 512;
        std::map<std::uint64_t, explorer::WorkItem> done;
        std::vector<std::vector<std::uint8_t>> claims;
        std::array<std::uint8_t, 32> ic{}; ic[0] = 0x7A;
        for (std::uint64_t wid : {10ull, 11ull, 12ull}) {
            explorer::WorkItem w{};
            w.id = wid; w.n = n; w.has_inputs = true; w.ic = ic;
            w.result_bytes.assign(32, 0x33);
            std::uint8_t cid[32];
            verifier::rederive_identity(w, cid);
            std::vector<std::uint8_t> pl(cid, cid + 32);
            for (int b = 0; b < 8; ++b) pl.push_back((std::uint8_t)(wid >> (8 * b)));
            pl.push_back((std::uint8_t)(n >> 8)); pl.push_back((std::uint8_t)(n & 0xFF));
            pl.push_back(0xC1);
            done[wid] = w;
            claims.push_back(pl);
        }
        const auto po = verifier::verify_pool(claims, done);
        CHECK(po.pass && po.content_dupes == 2,
              "verifier::verify_pool counts duplicate large claims (n=512 > 256) in content_dupes");
        usefulwork::g_claim_n_max_runtime = usefulwork::CLAIM_N_MAX;
    }

    // ---------- S5: Secure commitment-bound FS & CSPRNG Freivalds vs adversarial nullspace forgery ----------
    {
        const unsigned n = 16;
        std::vector<fp::fe> A((std::size_t)n * n), B((std::size_t)n * n), C((std::size_t)n * n);
        for (unsigned i = 0; i < n * n; ++i) {
            A[i] = fp::fe_from_u64(i * 31 + 7);
            B[i] = fp::fe_from_u64(i * 97 + 13);
        }
        pouw::gemm(A.data(), B.data(), C.data(), n);

        // Adversarial nullspace forgery against any fixed public challenge r_fixed:
        // D[0,0] = r_fixed[1], D[0,1] = -r_fixed[0] => (D * r_fixed)_0 == 0 => C' * r_fixed == A * (B * r_fixed)
        std::vector<fp::fe> r_fixed(n);
        for (unsigned k = 0; k < n; ++k) r_fixed[k] = fp::fe_from_u64(0x9E3779B97F4A7C15ull * (k + 1) + 7);
        std::vector<fp::fe> C_null = C;
        C_null[0] = fp::fe_add(C_null[0], r_fixed[1]);
        C_null[1] = fp::fe_sub(C_null[1], r_fixed[0]);
        CHECK(pouw::verify_freivalds_at(A, B, C_null, n, n, n, r_fixed),
              "mathematical proof witness: fixed public vector accepts nullspace forgery C' != A*B");

        for (const char* law : {"sponge", "sha2"}) {
            pouw::g_challenge_law = law;
            CHECK(pouw::verify_freivalds_fs(A, B, C, n, n, n), "commitment-bound FS Freivalds accepts honest product");
            CHECK(!pouw::verify_freivalds_fs(A, B, C_null, n, n, n),
                  "commitment-bound FS Freivalds rejects nullspace forgery C' != A*B");
            auto C_one = C; C_one[n * n - 1] = fp::fe_add(C_one[n * n - 1], fp::fe_one());
            CHECK(!pouw::verify_freivalds_fs(A, B, C_one, n, n, n),
                  "commitment-bound FS Freivalds rejects single-element tamper");
            // Tampering C changes comC and therefore rotates the entire FS challenge vector r
            std::vector<fp::fe> r1, r2;
            const fp::fe cA = pouw::array_commit(A), cB = pouw::array_commit(B);
            pouw::freivalds_challenges_fs(cA, cB, pouw::array_commit(C), n, n, n, r1);
            pouw::freivalds_challenges_fs(cA, cB, pouw::array_commit(C_null), n, n, n, r2);
            CHECK(r1.size() == n && r2.size() == n && !sc::feq(r1[0], r2[0]),
                  "commitment-bound FS challenge vector changes whenever C changes");
        }
        pouw::g_challenge_law = "sponge";

        // Verifier-private CSPRNG Freivalds: accepts honest square & rectangular products, rejects nullspace forgery
        CHECK(pouw::verify_freivalds_csprng(A, B, C, n, n, n), "CSPRNG Freivalds accepts honest square product");
        for (int trial = 0; trial < 16; ++trial)
            CHECK(!pouw::verify_freivalds_csprng(A, B, C_null, n, n, n), "CSPRNG Freivalds rejects nullspace forgery");

        // Rectangular (3 x 5) * (5 x 4) -> (3 x 4)
        const unsigned r = 3, k = 5, c = 4;
        std::vector<fp::fe> Ar(r * k), Br(k * c), Cr(r * c, fp::fe_zero());
        for (unsigned i = 0; i < r * k; ++i) Ar[i] = fp::fe_from_u64(i + 2);
        for (unsigned i = 0; i < k * c; ++i) Br[i] = fp::fe_from_u64(2 * i + 3);
        for (unsigned i = 0; i < r; ++i)
            for (unsigned j = 0; j < c; ++j)
                for (unsigned t = 0; t < k; ++t)
                    Cr[i * c + j] = fp::fe_add(Cr[i * c + j], fp::fe_mul(Ar[i * k + t], Br[t * c + j]));
        CHECK(pouw::verify_freivalds_fs(Ar, Br, Cr, r, c, k) &&
              pouw::verify_freivalds_csprng(Ar, Br, Cr, r, c, k),
              "Freivalds FS and CSPRNG verify rectangular GEMM (3x5)*(5x4)");
        CHECK(!pouw::verify_freivalds_fs(Ar, Br, Cr, 0, c, k), "Freivalds enforces shape_ok fail-closed");
    }

    std::printf(fails ? "== step90: %d FAILURE(S) ==\n" : "== step90: PASS ==\n", fails);
    return fails ? 1 : 0;
}
