// HSMA :: economics_scale.cpp - P23 (DEF-463): the VERIFIER COST MODEL at scale.
// The verifier's cost is a pure function of the shape (it does not depend on
// the proof): three array commitments, the output fold, the witness fold and
// two multilinear evaluations. This tool times every component at each n
// under both commitment laws, WITHOUT proving, so the model extends to sizes
// where proving (Theta(n^3) field multiplies) would take hours on this host.
// It also times the honest PROVER's pieces (the field GEMM and the sum-check)
// at the sizes the host can afford, and prints a JSON table.
// usage: economics_scale <out.json> [max_n]
#include <hsma/pouw.hpp>
#include <hsma/pouw/gemm_backend.hpp>
#include <hsma/pcs.hpp>
#include <hsma/sha256.hpp>
#include <cstdio>
#include <chrono>
#include <string>
#include <vector>
using namespace hsma;

static std::vector<fp::fe> mat(unsigned n, unsigned seed) {
    std::vector<fp::fe> m;
    m.reserve((std::size_t)n * n);
    std::uint64_t h = seed * 2654435761ull + 12345;
    for (std::size_t i = 0; i < (std::size_t)n * n; ++i) {
        h = h * 6364136223846793005ull + 1442695040888963407ull;
        m.push_back(fp::fe_from_u64((h >> 20) & 0xFFFFFull));
    }
    return m;
}
template <class F> static double ms(F f) {
    const auto t0 = std::chrono::steady_clock::now();
    f();
    return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
}

int main(int argc, char** argv) {
    const unsigned max_n = argc >= 3 ? (unsigned)std::atoi(argv[2]) : 4096u;
    FILE* f = std::fopen(argv[1], "w");
    std::fprintf(f, "{\n  \"host\": {\"nproc\": %u},\n  \"rows\": [\n", 2u);
    bool first = true;
    for (unsigned n : {64u, 128u, 256u, 512u, 1024u, 2048u, 4096u}) {
        // (10,000 is modelled from the per-element constants in docs/ECONOMIC_FEASIBILITY.md:
        // three 3.2 GB matrices do not fit beside the fold arrays on a 7 GB host)
        if (n > max_n) break;
        const auto A = mat(n, 1), B = mat(n, 2);
        std::vector<fp::fe> C((std::size_t)n * n);
        // the honest product only where the n^3 field GEMM is affordable (n <= 1024):
        // the fold's COST does not depend on the values; the Freivalds "OK" flag does
        const bool honest_product = (std::uint64_t)n * n * n <= 2ull * 1000ull * 1000ull * 1000ull;
        if (honest_product) pouw::gemm(A.data(), B.data(), C.data(), n);
        else C = mat(n, 3);
        const unsigned nv = pouw::kdim(n);
        fp::fe g = fp::fe_from_u64(7), d = fp::fe_from_u64(11);
        std::vector<fp::fe> r(nv);
        for (unsigned i = 0; i < nv; ++i) r[i] = fp::fe_from_u64(i + 1);
        const char* freivalds_ok = "null";
        double strip_only = 0, hash_only = 0, commit_sp = 0, commit_sh = 0, commit_sh_ni = 0, commit_one = 0, claim = 0, fold = 0, eval = 0, sumcheck = 0, open = 0, gemm = 0, parse = 0, freivalds = 0;
        if (n <= 1024) {   pouw::g_challenge_law = "sponge"; commit_sp = ms([&] { (void)pouw::array_commit(A); (void)pouw::array_commit(B); (void)pouw::array_commit(C); }); }
        // DEF-466: the SAME commitment under the two SHA-256 block transforms
        digest::g_sha_ni_enabled = false;
        {   pouw::g_challenge_law = "sha2";   commit_sh = ms([&] { (void)pouw::array_commit(A); (void)pouw::array_commit(B); (void)pouw::array_commit(C); }); }
        digest::g_sha_ni_enabled = true;
        {   pouw::g_challenge_law = "sha2";   commit_sh_ni = ms([&] { (void)pouw::array_commit(A); (void)pouw::array_commit(B); (void)pouw::array_commit(C); }); }
        {   // one array (the model): the per-claim cost a model-commitment cache would save
            const auto c1 = pouw::array_commit(A); const auto c2 = pouw::array_commit(B);
            commit_one = ms([&] { (void)pouw::array_commit(A); });
            if (c1 == c2) std::fprintf(stderr, " ");
        }
        pouw::g_challenge_law = "sha2";
        {   // the commitment's two halves, timed apart: the Montgomery->canonical strip (one field
            // multiply per element, the exact canonical bytes) and SHA-256 over those bytes
            std::vector<std::uint8_t> raw((std::size_t)n * n * 32);
            strip_only = ms([&] { for (std::size_t k = 0; k < A.size(); ++k) fp::fe_to_le_bytes(A[k], reinterpret_cast<std::byte*>(raw.data() + k * 32)); });
            std::uint8_t dig[32];
            hash_only = ms([&] { digest::sha256(raw.data(), raw.size(), dig); }) * 3.0;   // three arrays
            if (dig[0] == 0xFE && dig[1] == 0xED) std::fprintf(stderr, " ");
        }
        {   // the parse a verifier pays per ingested matrix: canonical check + Montgomery form
            std::vector<std::uint8_t> raw((std::size_t)n * n * 32);
            for (std::size_t k = 0; k < A.size(); ++k) fp::fe_to_le_bytes(A[k], reinterpret_cast<std::byte*>(raw.data() + k * 32));
            std::vector<fp::fe> out((std::size_t)n * n);
            volatile std::size_t sink = 0;
            parse = ms([&] { for (std::size_t k = 0; k < out.size(); ++k) out[k] = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(raw.data() + k * 32)).value; sink += out[7].l[0]; });
            if (sink == 12345) std::fprintf(stderr, " ");
        }
        {   // Freivalds in the SAME field arithmetic (an EXACT check for a verifier that holds A, B, C):
            // r uniform in F_p^n; C.r == A.(B.r) — one round has soundness error 1/p over F_p
            std::vector<fp::fe> r(n), br(n, fp::fe_zero()), cr(n, fp::fe_zero()), abr(n, fp::fe_zero());
            for (unsigned k = 0; k < n; ++k) r[k] = fp::fe_from_u64(0x9E3779B97F4A7C15ull * (k + 1) + 7);
            freivalds = ms([&] {
                for (unsigned k = 0; k < n; ++k) { fp::fe acc = fp::fe_zero(); for (unsigned j = 0; j < n; ++j) acc = fp::fe_add(acc, fp::fe_mul(B[(std::size_t)k * n + j], r[j])); br[k] = acc; }
                for (unsigned i = 0; i < n; ++i) { fp::fe acc = fp::fe_zero(); for (unsigned k = 0; k < n; ++k) acc = fp::fe_add(acc, fp::fe_mul(A[(std::size_t)i * n + k], br[k])); abr[i] = acc; }
                for (unsigned i = 0; i < n; ++i) { fp::fe acc = fp::fe_zero(); for (unsigned j = 0; j < n; ++j) acc = fp::fe_add(acc, fp::fe_mul(C[(std::size_t)i * n + j], r[j])); cr[i] = acc; }
            });
            bool ok = true; for (unsigned i = 0; i < n; ++i) ok = ok && (cr[i] == abr[i]);
            std::fprintf(stderr, "n=%u freivalds %s (%.1f ms)\n", n, honest_product ? (ok ? "OK" : "MISMATCH") : "not checked (no honest product at this size)", freivalds);
            if (!honest_product) freivalds_ok = "null"; else freivalds_ok = ok ? "true" : "false";
        }
        {   volatile std::uint64_t sink = 0;   // keep the result alive so the optimiser cannot elide the fold
            claim = ms([&] { const auto c = pouw::claim_from_C(C, n, n, g, d); sink += c.l[0]; });
            if (sink == 0xdeadbeefull) std::fprintf(stderr, " ");
        }
        std::vector<fp::fe> a, b, ap, bp;
        fold = ms([&] { pouw::fold_witness(A, B, n, n, n, g, d, a, b); pouw::pad_to(a, nv, ap); pouw::pad_to(b, nv, bp); });
        {   volatile std::uint64_t sink = 0;
            eval = ms([&] { const auto x = sc::direct_eval(ap, r); const auto y = sc::direct_eval(bp, r); sink += x.l[0] + y.l[0]; });
            if (sink == 0xdeadbeefull) std::fprintf(stderr, " ");
        }
        sumcheck = ms([&] { auto T = sc::prove_2(nv, ap, bp); (void)sc::verify(T, T.claims[0]); });
        open = ms([&] { auto O = pcs::open_2_at(ap, bp, r); (void)pcs::verify_at(O, O.claims[0], r); });
        // the prover's field GEMM (Theta(n^3) Montgomery multiplies) — only where affordable
        if ((std::uint64_t)n * n * n <= 2ull * 1000ull * 1000ull * 1000ull) gemm = ms([&] { pouw::gemm(A.data(), B.data(), C.data(), n); });
        const double rest = claim + fold + eval + sumcheck + open;
        const double verify_sha2 = commit_sh + rest;
        const double verify_sha2_ni = commit_sh_ni + rest;
        const double verify_sponge = (n <= 1024) ? commit_sp + rest : 0.0;
        std::fprintf(f, "%s    {\"n\": %u, \"sha_ni\": %s, \"commit3_sponge_ms\": %.3f, \"commit3_sha2_ms\": %.3f, \"commit3_sha2_hw_ms\": %.3f, "
                         "\"commit_one_array_ms\": %.3f, \"strip3_ms\": %.3f, \"hash3_ms\": %.3f, \"parse_one_matrix_ms\": %.3f, \"freivalds_field_ms\": %.3f, \"freivalds_ok\": %s, \"honest_product\": %s, "
                         "\"claim_from_C_ms\": %.3f, "
                         "\"fold_witness_ms\": %.3f, \"direct_eval_ms\": %.3f, \"sumcheck_prove_verify_ms\": %.3f, \"pcs_open_verify_ms\": %.3f, "
                         "\"verify_total_sha2_ms\": %.3f, \"verify_total_sha2_hw_ms\": %.3f, \"verify_total_sponge_ms\": %.3f, \"field_gemm_ms\": %.3f, \"elements\": %llu, "
                         "\"field_bytes_per_matrix\": %llu}\n",
                     first ? "" : ",\n", n, digest::sha_ni_available() ? "true" : "false", commit_sp, commit_sh, commit_sh_ni, commit_one, strip_only, hash_only, parse, freivalds, freivalds_ok, honest_product ? "true" : "false",
                     claim, fold, eval, sumcheck, open, verify_sha2, verify_sha2_ni, verify_sponge, gemm,
                     (unsigned long long)((std::size_t)n * n), (unsigned long long)((std::size_t)n * n * 32));
        first = false;
        std::fflush(f);
        std::fprintf(stderr, "n=%u done (verify sha2 %.1f ms portable / %.1f ms hw)\n", n, verify_sha2, verify_sha2_ni);
    }
    std::fprintf(f, "\n  ]\n}\n");
    std::fclose(f);
    return 0;
}
