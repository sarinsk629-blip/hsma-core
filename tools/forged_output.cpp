// HSMA :: forged_output.cpp - P22 PHASE 1: the COORDINATED INVALID-OUTPUT attack.
// Not a field mutation: a proof whose transcript is mathematically VALID for
// the real product A x B, but whose output claim is derived from a FALSE C'.
//   C'      = C with one element changed
//   comC'   = commit(C'), (gamma', delta') = FS(comA, comB, comC')
//   T       = the HONEST degree-2 sum-check of A, B under (gamma', delta')
//             (so sum_k a b == claim_from_C(C, gamma', delta'))
//   P.claim = claim_from_C(C', gamma', delta')   <- the lie
// A verifier that joins "claim == fold(C')" to "sumcheck.claims[0] == claim"
// rejects; a verifier that checks the two separately accepts.
// usage: forged_output <n> <law sponge|sha2> <out.bin> <a.hex> <b.hex> <c_prime.hex> <c_true.hex>
#include <hsma/pouw.hpp>
#include <hsma/pouw/gemm_backend.hpp>
#include <hsma/proofserde.hpp>
#include <cstdio>
#include <string>
#include <vector>
using namespace hsma;

static std::vector<fp::fe> mat(unsigned n, unsigned seed) {
    std::vector<fp::fe> m;
    std::uint64_t h = seed * 2654435761ull + 12345;
    for (std::size_t i = 0; i < (std::size_t)n * n; ++i) {
        h = h * 6364136223846793005ull + 1442695040888963407ull;
        m.push_back(fp::fe_from_u64((h >> 20) & 0xFFFFFull));
    }
    return m;
}
static void dump(const char* path, const std::vector<fp::fe>& v) {
    FILE* g = std::fopen(path, "w");
    for (const auto& e : v) { std::uint8_t b[32]; fp::fe_to_le_bytes(e, reinterpret_cast<std::byte*>(b)); for (int i = 31; i >= 0; --i) std::fprintf(g, "%02x", b[i]); }
    std::fclose(g);
}

int main(int argc, char** argv) {
    if (argc < 8) { std::fprintf(stderr, "usage: forged_output <n> <law> <out.bin> <a.hex> <b.hex> <c_prime.hex> <c_true.hex>\n"); return 2; }
    const unsigned n = (unsigned)std::atoi(argv[1]);
    pouw::g_challenge_law = argv[2];
    const auto A = mat(n, 1), B = mat(n, 2);
    std::vector<fp::fe> C((std::size_t)n * n);
    pouw::gemm(A.data(), B.data(), C.data(), n);
    auto Cp = C;
    Cp[7] = fp::fe_add(Cp[7], fp::fe_one());                 // ONE element changed: C' != A x B

    pouw::GemmProofV2 P;
    P.rows = P.cols = P.inner = n;
    P.comA = pouw::array_commit(A);
    P.comB = pouw::array_commit(B);
    P.comC = pouw::array_commit(Cp);                          // the commitment to the FALSE output
    pouw::fs_challenges(P.comA, P.comB, P.comC, n, n, n, P.gamma, P.delta);   // challenges derived from C'
    P.claim = pouw::claim_from_C(Cp, n, n, P.gamma, P.delta);                  // the LIE: the fold of C'
    std::vector<fp::fe> a, b, ap, bp;
    pouw::fold_witness(A, B, n, n, n, P.gamma, P.delta, a, b);                 // the HONEST witness fold
    const unsigned nv = pouw::kdim(n);
    pouw::pad_to(a, nv, ap); pouw::pad_to(b, nv, bp);
    P.T = sc::prove_2(nv, ap, bp);                                             // an HONEST, valid sum-check for A x B
    P.O = pcs::open_2_at(ap, bp, P.T.r);
    // what the sum-check actually proves:
    const fp::fe true_claim = pouw::claim_from_C(C, n, n, P.gamma, P.delta);
    std::printf("sumcheck.claims[0] == fold(C_true): %s\n", sc::feq(P.T.claims[0], true_claim) ? "yes" : "no");
    std::printf("sumcheck.claims[0] == fold(C_prime): %s\n", sc::feq(P.T.claims[0], P.claim) ? "yes (attack fails by construction)" : "NO (the lie)");
    const auto blob = proofserde::serialize_gemm_proof_v2(P);
    FILE* f = std::fopen(argv[3], "wb"); std::fwrite(blob.data(), 1, blob.size(), f); std::fclose(f);
    dump(argv[4], A); dump(argv[5], B); dump(argv[6], Cp); dump(argv[7], C);
    std::printf("C++ verify_gemm_v2(P, A, B, C_prime): %s\n", pouw::verify_gemm_v2(P, A, B, Cp) ? "ACCEPT" : "REJECT");
    return 0;
}
