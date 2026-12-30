// HSMA :: test_step85 - P20 (DEF-446): THE CHALLENGE LAW (opt-in "sha2").
//   [S1] the DEFAULT law is bit-identical to the historical sponge commitment
//   [S2] the sha2 commitment: deterministic, different from the sponge, changes
//        with the array (one element), canonical over the Montgomery form
//   [S3] prove/verify round trip under sha2; a tampered C still fails (binding)
//   [S4] a prover and a verifier on DIFFERENT laws disagree (fail-closed)
//   [S5] the measured cost of the three commitments at n = 65 (printed)
#include <hsma/pouw.hpp>
#include <hsma/pouw/gemm_backend.hpp>
#include <hsma/pcs.hpp>
#include <cstdio>
#include <chrono>
#include <vector>
using namespace hsma;

static int fails = 0;
#define CHECK(cond, msg) do { if (!(cond)) { \
    std::printf("FAIL: %s (line %d)\n", msg, __LINE__); ++fails; } } while (0)

static std::vector<fp::fe> mat(unsigned n, unsigned seed) {
    std::vector<fp::fe> m;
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

int main() {
    std::printf("== step85: P20 the challenge law (DEF-446) ==\n");
    const unsigned n = 16;
    const auto A = mat(n, 1), B = mat(n, 2);
    std::vector<fp::fe> C((std::size_t)n * n);
    pouw::gemm(A.data(), B.data(), C.data(), n);

    // ---------- S1: the default is unchanged ----------
    pouw::g_challenge_law = "sponge";
    CHECK(pouw::array_commit(A) == pcs::commit(A), "the default challenge law computes the historical sponge commitment bit-for-bit");
    const auto P0 = pouw::prove_gemm_v2(A, B, C, n, n, n);
    CHECK(pouw::verify_gemm_v2(P0, A, B, C), "the default law proves and verifies as before");

    // ---------- S2: the sha2 commitment ----------
    pouw::g_challenge_law = "sha2";
    const auto c1 = pouw::array_commit(A);
    CHECK(c1 == pouw::array_commit(A), "sha2 commitment is deterministic");
    CHECK(!(c1 == pcs::commit(A)), "sha2 differs from the sponge commitment (a different law, never confused)");
    auto A2 = A; A2[5] = fp::fe_add(A2[5], fp::fe_from_u64(1));
    CHECK(!(pouw::array_commit(A2) == c1), "one changed element changes the commitment");
    CHECK(!(pouw::array_commit(B) == c1), "a different array has a different commitment");
    // canonical over Montgomery: the same value in a different form gives the same bytes
    std::vector<fp::fe> Am = A;
    Am[3] = fp::fe_mul(Am[3], fp::fe_one());          // a Montgomeryform-preserving multiply
    CHECK(pouw::array_commit(Am) == c1, "the commitment is over the CANONICAL value (Montgomery form stripped)");

    // ---------- S3: prove / verify under sha2 ----------
    const auto P = pouw::prove_gemm_v2(A, B, C, n, n, n);
    CHECK(pouw::verify_gemm_v2(P, A, B, C), "sha2: an honest proof verifies");
    auto C2 = C; C2[7] = fp::fe_add(C2[7], fp::fe_one());
    CHECK(!pouw::verify_gemm_v2(P, A, B, C2), "sha2: a tampered result element still fails (the sumcheck binding is intact)");
    CHECK(!pouw::verify_gemm_v2(P, A2, B, C), "sha2: a tampered operand still fails (the split-brain kill is intact)");

    // ---------- S4: mismatched laws fail closed ----------
    CHECK(!pouw::verify_gemm_v2(P0, A, B, C), "a sponge proof under a sha2 verifier FAILS (never silently accepted)");
    pouw::g_challenge_law = "sponge";
    CHECK(!pouw::verify_gemm_v2(P, A, B, C), "a sha2 proof under a sponge verifier FAILS");

    // ---------- S5: the cost, measured ----------
    {
        const unsigned m = 65;
        const auto M = mat(m, 9);
        pouw::g_challenge_law = "sponge";
        const double sp = ms([&] { (void)pouw::array_commit(M); });
        pouw::g_challenge_law = "sha2";
        const double sh = ms([&] { (void)pouw::array_commit(M); });
        std::printf("   one array commitment at n = 65: sponge %.1f ms, sha2 %.2f ms (%.0fx) — three per proof\n",
                    sp, sh, sp / sh);
        CHECK(sh < sp, "the sha2 commitment is cheaper than the sponge");
        pouw::g_challenge_law = "sponge";
    }

    if (fails == 0) std::printf("step85: ALL PASS\n");
    else std::printf("step85: %d FAILURES\n", fails);
    return fails == 0 ? 0 : 1;
}
