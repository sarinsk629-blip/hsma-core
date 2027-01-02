// HSMA :: test_step91 - P25: the external review's attacks against the PoUW proof
// path (DEF-478 .. DEF-482), kept as regression tests.
//
// THE REVIEW (2027-01-02, an AI review reproduced by compiled exploits): against the
// tree of 5d51b57 the node's external-proof settlement ACCEPTED
//   [1] a wrong output with two cells chosen to cancel under gamma,
//   [2] an output with no matrix multiply behind it at all (the gamma-folded product
//       in row 0, zeros elsewhere) for full credit,
//   [3] a zero-round sumcheck over a rank-1 stand-in (direct library call),
//   [4] two different weight vectors with ONE Pedersen registration commitment,
//   [5] a sharded proof with 1 of 16 blocks proven,
//   [6] a model commitment opened to any digest.
// Every attack is REJECTED here; every honest control still PASSES. The attack
// constructions are the reviewer's. DEC-090: integers only.
#include <hsma/pouw.hpp>
#include <hsma/proofserde.hpp>
#include <hsma/pouw/block_shard.hpp>
#include <hsma/pouw/model_commit.hpp>
#include <hsma/pedersen.hpp>
#include <cstdio>
#include <cstring>
#include <vector>
using namespace hsma;
using V = std::vector<fp::fe>;

static int fails = 0;
static void chk(bool ok, const char* w) {
    if (!ok) { std::printf("FAIL: %s\n", w); ++fails; }
}
static std::uint64_t st = 0x123456789abcdefULL;
static fp::fe rnd() {
    st ^= st << 13; st ^= st >> 7; st ^= st << 17;
    return fp::fe_from_u64(st * 0x9E3779B97F4A7C15ULL);
}
static V mul(const V& A, const V& B, unsigned n) {
    V C((std::size_t)n * n, fp::fe_zero());
    for (unsigned i = 0; i < n; ++i)
        for (unsigned j = 0; j < n; ++j) {
            fp::fe s = fp::fe_zero();
            for (unsigned k = 0; k < n; ++k) s = fp::fe_add(s, fp::fe_mul(A[(std::size_t)i * n + k], B[(std::size_t)k * n + j]));
            C[(std::size_t)i * n + j] = s;
        }
    return C;
}
static unsigned diff(const V& a, const V& b) {
    unsigned d = 0;
    for (std::size_t i = 0; i < a.size(); ++i) d += !sc::feq(a[i], b[i]);
    return d;
}
// the node's settlement sequence for a delivered proof: wire -> parse -> verify on the delivered arrays
static bool wire(const pouw::GemmProofV2& P, const V& A, const V& B, const V& C) {
    const auto blob = proofserde::serialize_gemm_proof_v2(P);
    const auto r = proofserde::parse_gemm_proof_v2(blob);
    return r.ok && pouw::verify_gemm_v2(r.P, A, B, C);
}

int main() {
    std::printf("test_step91: the external review's attacks (DEF-478..482)\n");
    const unsigned n = 65;                       // the smallest rung that earns credit
    V A((std::size_t)n * n), B((std::size_t)n * n);
    for (auto& x : A) x = rnd();
    for (auto& x : B) x = rnd();
    const V C = mul(A, B, n);
    const std::uint64_t credit = pouw::weight_checked(n, n, n, A.size(), B.size(), C.size(), 1);
    chk(credit == 274625ull, "the n=65 rung is worth 274,625 MACs");

    // ---- the honest control (both challenge laws) ----
    for (int law = 0; law < 2; ++law) {
        pouw::g_challenge_law = law ? "sha2" : "sponge";
        const auto P = pouw::prove_gemm_v2(A, B, C, n, n, n);
        chk(pouw::verify_gemm_v2(P, A, B, C), law ? "honest proof verifies (sha2 law)" : "honest proof verifies (sponge law)");
        chk(wire(P, A, B, C), law ? "honest proof verifies through the wire (sha2 law)" : "honest proof verifies through the wire (sponge law)");
        chk(P.T.nv == pouw::kdim(n) && P.T.d == 2u, "the honest transcript has kdim(inner) rounds of degree 2");

        // ---- S1 [1]: two wrong cells that cancel under gamma ----
        // The v1 gamma ignored comC; the attacker picked C1 = C + gamma*e0 - e_n and the
        // fold of C1 equalled the fold of C. gamma now depends on comC, so the fold no
        // longer cancels: the same construction is rejected.
        {
            fp::fe g = fp::fe_zero(), d = fp::fe_zero();
            pouw::fs_challenges(pouw::array_commit(A), pouw::array_commit(B), pouw::array_commit(C), n, n, n, g, d);
            V C1 = C;
            C1[0] = fp::fe_add(C1[0], g);
            C1[(std::size_t)n] = fp::fe_sub(C1[(std::size_t)n], fp::fe_one());
            chk(diff(C, C1) == 2u, "S1 the construction changes exactly two cells");
            const auto P1 = pouw::prove_gemm_v2(A, B, C1, n, n, n);
            chk(!pouw::verify_gemm_v2(P1, A, B, C1), "S1 [1] two cancelling cells REJECTED (library)");
            chk(!wire(P1, A, B, C1), "S1 [1] two cancelling cells REJECTED (wire)");

            // ---- S2 [2]: no matrix multiply at all ----
            // a = (sum_i gamma^i A[i,:]); row 0 of C2 holds a*B, every other row is zero.
            V C2((std::size_t)n * n, fp::fe_zero());
            fp::fe gp = fp::fe_one();
            V a(n, fp::fe_zero());
            for (unsigned i = 0; i < n; ++i) {
                for (unsigned k = 0; k < n; ++k) a[k] = fp::fe_add(a[k], fp::fe_mul(gp, A[(std::size_t)i * n + k]));
                gp = fp::fe_mul(gp, g);
            }
            for (unsigned j = 0; j < n; ++j)
                for (unsigned k = 0; k < n; ++k)
                    C2[j] = fp::fe_add(C2[j], fp::fe_mul(a[k], B[(std::size_t)k * n + j]));
            chk(diff(C, C2) == n * n, "S2 every cell of the zero-GEMM output is wrong");
            const auto P2 = pouw::prove_gemm_v2(A, B, C2, n, n, n);
            chk(!pouw::verify_gemm_v2(P2, A, B, C2), "S2 [2] zero-GEMM output REJECTED (library)");
            chk(!wire(P2, A, B, C2), "S2 [2] zero-GEMM output REJECTED (wire) - no credit for 274,625 MACs");

            // ---- S3 [3]: a zero-round transcript over a rank-1 stand-in ----
            V C3((std::size_t)n * n);
            {
                V ra(n, fp::fe_zero()), cb(n, fp::fe_zero());
                for (unsigned i = 0; i < n; ++i)
                    for (unsigned k = 0; k < n; ++k) {
                        ra[i] = fp::fe_add(ra[i], A[(std::size_t)i * n + k]);
                        cb[i] = fp::fe_add(cb[i], B[(std::size_t)k * n + i]);
                    }
                for (unsigned i = 0; i < n; ++i)
                    for (unsigned j = 0; j < n; ++j) C3[(std::size_t)i * n + j] = fp::fe_mul(ra[i], cb[j]);
            }
            pouw::GemmProofV2 P3;
            P3.rows = P3.cols = P3.inner = n;
            P3.comA = pouw::array_commit(A); P3.comB = pouw::array_commit(B); P3.comC = pouw::array_commit(C3);
            pouw::fs_challenges(P3.comA, P3.comB, P3.comC, n, n, n, P3.gamma, P3.delta);
            P3.claim = pouw::claim_from_C(C3, n, n, P3.gamma, P3.delta);
            {
                V x, y;
                pouw::fold_witness(A, B, n, n, n, P3.gamma, P3.delta, x, y);
                fp::fe sx = fp::fe_zero(), sy = fp::fe_zero();
                for (unsigned k = 0; k < n; ++k) { sx = fp::fe_add(sx, x[k]); sy = fp::fe_add(sy, y[k]); }
                P3.T.nv = 0; P3.T.d = 2; P3.T.claims = {P3.claim}; P3.T.fa = sx; P3.T.fb = sy;
                P3.O.nv = 0; P3.O.d = 2; P3.O.claims = {P3.claim}; P3.O.fa = sx; P3.O.fb = sy;
            }
            chk(diff(C, C3) == n * n, "S3 every cell of the rank-1 stand-in is wrong");
            chk(!pouw::verify_gemm_v2(P3, A, B, C3), "S3 [3] zero-round transcript REJECTED (library)");
            chk(!wire(P3, A, B, C3), "S3 [3] zero-round transcript REJECTED (wire)");
            // the shape law: one round too many, or degree 1, is refused too
            pouw::GemmProofV2 P3b = P3;
            P3b.T.nv = P3b.O.nv = pouw::kdim(n) + 1;
            chk(!pouw::verify_gemm_v2(P3b, A, B, C3), "S3 a transcript with too many rounds REJECTED");
            pouw::GemmProofV2 P3c = P;
            P3c.T.d = 1;
            chk(!pouw::verify_gemm_v2(P3c, A, B, C), "S3 a degree-1 transcript REJECTED");

            // ---- S4: the challenge law itself ----
            // gamma and delta move with the output commitment (they did not before), and
            // neither is ever zero over a run of shapes.
            {
                fp::fe g2 = fp::fe_zero(), d2 = fp::fe_zero();
                pouw::fs_challenges(P3.comA, P3.comB, pouw::array_commit(C2), n, n, n, g2, d2);
                chk(!sc::feq(g, g2) && !sc::feq(d, d2), "S4 gamma AND delta depend on comC");
                chk(!fp::fe_is_zero(g) && !fp::fe_is_zero(d), "S4 challenges are non-zero");
                for (unsigned m : {1u, 2u, 3u, 65u, 100u}) {
                    V Am((std::size_t)m * m, fp::fe_from_u64(5)), Bm((std::size_t)m * m, fp::fe_from_u64(7)), Cm = mul(Am, Bm, m);
                    fp::fe gg, dd;
                    pouw::fs_challenges(pouw::array_commit(Am), pouw::array_commit(Bm), pouw::array_commit(Cm), m, m, m, gg, dd);
                    const auto Pm = pouw::prove_gemm_v2(Am, Bm, Cm, m, m, m);
                    chk(!fp::fe_is_zero(gg) && !fp::fe_is_zero(dd) && pouw::verify_gemm_v2(Pm, Am, Bm, Cm), "S4 honest small shapes verify");
                }
            }
        }
    }
    pouw::g_challenge_law = "sponge";

    // ---- S5 [4]: the Pedersen bases no longer have public discrete logs ----
    {
        std::uint64_t ORD[4];
        for (int i = 0; i < 4; ++i) ORD[i] = pallas_gen::MOD[i];
        // the v1 collision: shift weight between positions 0 and 1 by the (public) logs
        auto h = [&](unsigned i) {
            char buf[40];
            std::snprintf(buf, sizeof buf, "HSMA_PEDERSEN_VESTA_H%u", i);
            std::uint8_t dg[32];
            digest::sha256((const std::uint8_t*)buf, std::strlen(buf), dg);
            std::uint64_t x[4];
            pedutil::scalar_from_digest(dg, ORD, x);
            return fp::fe{std::array<std::uint64_t, 4>{{x[0], x[1], x[2], x[3]}}};
        };
        V M(A.begin(), A.begin() + 16), M2 = M;
        M2[0] = fp::fe_add(M2[0], h(1));
        M2[1] = fp::fe_sub(M2[1], h(0));
        chk(diff(M, M2) == 2u, "S5 the construction changes two weights");
        const std::uint64_t rp[4] = {7, 0, 0, 0};
        chk(!pouw::ped_eq(pedv::commit_vec(M, rp, ORD), pedv::commit_vec(M2, rp, ORD)), "S5 [4] the v1 collision arithmetic yields DISTINCT commitments");
        for (unsigned i = 0; i < 16; ++i) {
            const g2v::PtV H = pedv::base_h(i, ORD);
            fq::fev x, y;
            chk(g2v::to_affine(H, x, y) && g2v::on_curve(H), "S5 every base is on the curve");
        }
    }

    // ---- S6 [5]: the sharded verifier requires every grid cell exactly once ----
    {
        const unsigned N = 8, m = 2;
        V a8(A.begin(), A.begin() + 64), b8(B.begin(), B.begin() + 64);
        const V c8 = mul(a8, b8, N);
        chk(pouw::shard::verify_sharded(pouw::shard::prove_sharded(a8, b8, c8, N, m), a8, b8, c8, 99, 16).pass,
            "S6 the honest sharded proof passes (16 of 16 sampled)");
        auto S = pouw::shard::prove_sharded(a8, b8, c8, N, m);
        for (std::size_t k = 1; k < S.proofs.size(); ++k) { S.proofs[k] = S.proofs[0]; S.blocks[k] = S.blocks[0]; }
        S.root = pouw::shard::rederive_root(S);
        V junk = c8;
        for (unsigned i = 0; i < N; ++i)
            for (unsigned j = 0; j < N; ++j) if (i >= m || j >= m) junk[(std::size_t)i * N + j] = rnd();
        chk(!pouw::shard::verify_sharded(S, a8, b8, junk, 99, 16).pass, "S6 [5] 1 of 16 blocks proven REJECTED");
        auto S2 = pouw::shard::prove_sharded(a8, b8, c8, N, m);
        S2.blocks[5] = S2.blocks[4];                        // one cell claimed twice, one left out
        S2.root = pouw::shard::rederive_root(S2);
        chk(!pouw::shard::verify_sharded(S2, a8, b8, c8, 99, 16).pass, "S6 a duplicated grid cell REJECTED");
    }

    // ---- S7 [6]: the model commitment cannot be opened to another digest ----
    {
        namespace mc = pouw::mcommit;
        std::uint8_t W[96];
        for (int i = 0; i < 96; ++i) W[i] = std::uint8_t(i * 7 + 3);
        const auto D = mc::weight_digest(W, 96);
        std::uint8_t W2[96];
        std::memcpy(W2, W, 96); W2[50] ^= 0x01;
        const auto Dfake = mc::weight_digest(W2, 96);
        mc::Registry R;
        const std::uint64_t r = 424242;
        chk(R.register_model(1, mc::commit(D, r)), "S7 model registered");
        chk(R.workload_admitted(1, D, r), "S7 the honest opening is admitted");
        chk(!R.workload_admitted(1, Dfake, r), "S7 the wrong digest is rejected");
        // the v1 attack solved r = (C - digest) * g^-1 for any digest. v2 has no such
        // arithmetic: a search over 2^16 candidate openings finds none.
        const auto Creg = mc::commit(D, r);
        bool forged = false;
        for (std::uint64_t rc = 0; rc < (1ull << 16) && !forged; ++rc)
            forged = mc::opens(Creg, Dfake, rc);
        chk(!forged, "S7 [6] no opening to the wrong digest in 65,536 attempts (was: solved in one step)");
        chk(mc::weight_digest(W, 96) == D && mc::weight_digest(W2, 96) != D, "S7 the digest is deterministic and tamper-sensitive");
        std::uint8_t Wt[32], Wl[33];
        for (int i = 0; i < 33; ++i) Wl[i] = std::uint8_t(i);
        std::memcpy(Wt, Wl, 32);
        chk(mc::weight_digest(Wt, 32) != mc::weight_digest(Wl, 33), "S7 the digest separates lengths");
    }

    // ---- S8: the node's settlement sequence on a DELIVERED proof ----
    {
        // recompute mode (the node computes C itself): the control
        const auto P = pouw::prove_gemm_v2(A, B, C, n, n, n);
        const auto blob = proofserde::serialize_gemm_proof_v2(P);
        const auto pr = proofserde::parse_gemm_proof_v2(blob);
        chk(pr.ok && pouw::verify_gemm_v2(pr.P, A, B, C), "S8 an honest delivered proof settles");
        // the same delivered proof with the OUTPUT swapped for the attack's: rejected
        V Cbad = C; Cbad[7] = fp::fe_add(Cbad[7], fp::fe_one());
        chk(!pouw::verify_gemm_v2(pr.P, A, B, Cbad), "S8 a one-cell tamper of the delivered output REJECTED");
        chk(!pouw::verify_gemm_v2(pr.P, A, B, mul(B, A, n)), "S8 the transposed product REJECTED");
        V Aw = A; Aw[0] = fp::fe_add(Aw[0], fp::fe_one());
        chk(!pouw::verify_gemm_v2(pr.P, Aw, B, C), "S8 a tampered input REJECTED");
    }

    std::printf("test_step91: %s (%d failures)\n", fails ? "FAIL" : "ALL PASS", fails);
    return fails ? 1 : 0;
}
