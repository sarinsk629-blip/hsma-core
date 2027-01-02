// HSMA :: pouw.hpp - P1-17 (the PoUW wiring: GEMM -> sumcheck -> weight, DEC-245).
//
// THE REDUCTION (one degree-2 sumcheck binds the WHOLE GEMM):
//   a(k)  = sum_i gamma^i A(i,k)            [prover folds rows]
//   b(k)  = sum_j delta^j B(k,j)            [prover folds cols]
//   claim = sum_{i,j} gamma^i delta^j C(i,j) [verifier, from the output]
//   IDENTITY: sum_k a(k)b(k) = claim.
//   A faked output deviates unless (gamma,delta) hits the zero set of
//   the deviation polynomial D(gamma,delta) = sum_ij D_ij gamma^i delta^j,
//   whose TOTAL degree is (rows-1)+(cols-1): prob <= (rows+cols-2)/p
//   (P22, DEF-458: the P1-17 comment said 2(n-1)/p — the multilinear/bit
//   degree — but gamma is raised to the INTEGER power i, so the ordinary
//   degree is the bound; at n = 256 it is 510/p ~ 2^-245, not 16/p).
//   THAT BOUND HOLDS ONLY IF THE PROVER CANNOT SEE (gamma, delta) BEFORE IT
//   FIXES THE OUTPUT (DEF-478). Until 2027-01-02 gamma was derived from
//   comA and comB alone — values the prover knows before it chooses C — so
//   a prover chose a wrong C with the same gamma/delta fold as the true
//   product (two cancelling cells, or the folded product in row 0 and zeros
//   elsewhere: no matrix multiply at all) and the full chain accepted it.
//   Now both challenges are derived from all THREE commitments (and the
//   shape): the output is fixed before any challenge exists.
//
// THE SECURITY CHECKS (all must pass):
//   [identity] sc::verify(T, claim) - faked RESULTS are caught here.
//   [binding]  T.fa/T.fb == MLE of the verifier's OWN arrays at T.r -
//              faked WITNESSES are caught here. Probe-grade: direct_eval.
//              P1-18: PCS commit(A),commit(B), open at T.r.
//   [shape]    the transcript's shape is dictated by the dimensions, never
//              by the proof (DEF-479): a zero-round transcript once verified
//              a rank-1 stand-in for the product.
//   [direct]   Freivalds C*x = A*(B*x) with x derived (SHA-256) from the three
//              commitments (DEF-479): while the verifier holds A, B and C it
//              checks the product directly, through algebra independent of the
//              sumcheck and of Poseidon. A wrong output must fool both.
//
// THE PoUW WEIGHT (P7, DEF-411): one verified proof pays rows*cols*inner —
// the MEASURED MAC count of a SHAPE-VALIDATED proof. The old inner^3 law
// paid the proof's own ADVERTISED label (external review, Nov 2026).
//
// HONEST SCOPE (P1-17): wiring + weight. Poseidon-FS challenges, PCS
// bindings, epoch aggregation = P1-18.
#pragma once
#include <hsma/sumcheck.hpp>
#include <cstring>
#include <hsma/pcs.hpp>
#include <hsma/pedersen.hpp>
#include <vector>
#include <cstdint>

namespace hsma::pouw {

using sc::Transcript;

struct GemmProof {
    fp::fe claim{};      // sum_{i,j} gamma^i delta^j C(i,j)
    Transcript T{};      // the degree-2 sumcheck transcript
    unsigned inner{};    // the k-dimension (the work measure)
};

// prover-side reduction: fold the GEMM into the k-index arrays
inline void fold_witness(
    const std::vector<fp::fe>& A, const std::vector<fp::fe>& B,
    unsigned rows, unsigned cols, unsigned inner,
    const fp::fe& gamma, const fp::fe& delta,
    std::vector<fp::fe>& a, std::vector<fp::fe>& b) noexcept
{
    a.assign(inner, fp::fe_zero());
    b.assign(inner, fp::fe_zero());
    fp::fe gp = fp::fe_one();                  // gamma^i
    for (unsigned i = 0; i < rows; ++i) {
        for (unsigned k = 0; k < inner; ++k)
            a[k] = fp::fe_add(a[k], fp::fe_mul(gp, A[i * inner + k]));
        gp = fp::fe_mul(gp, gamma);
    }
    fp::fe dp = fp::fe_one();                  // delta^j
    for (unsigned j = 0; j < cols; ++j) {
        for (unsigned k = 0; k < inner; ++k)
            b[k] = fp::fe_add(b[k], fp::fe_mul(dp, B[k * cols + j]));
        dp = fp::fe_mul(dp, delta);
    }
}

// verifier-side claim from the (received or committed) output matrix
inline fp::fe claim_from_C(
    const std::vector<fp::fe>& C, unsigned rows, unsigned cols,
    const fp::fe& gamma, const fp::fe& delta) noexcept
{
    // P23 (DEF-463): row sums first, then the gamma fold — ONE multiply per
    // element instead of two (2 n^2 -> n^2). The field is exact, so the value
    // is bit-identical to the former double loop gp * (dp * C[i][j]); the
    // conformance test keeps the old formula as the reference.
    fp::fe acc = fp::fe_zero();
    fp::fe gp = fp::fe_one();                  // gamma^i
    for (unsigned i = 0; i < rows; ++i) {
        fp::fe row = fp::fe_zero();            // sum_j delta^j C(i,j)
        fp::fe dp = fp::fe_one();
        for (unsigned j = 0; j < cols; ++j) {
            row = fp::fe_add(row, fp::fe_mul(dp, C[i * cols + j]));
            dp = fp::fe_mul(dp, delta);
        }
        acc = fp::fe_add(acc, fp::fe_mul(gp, row));
        gp = fp::fe_mul(gp, gamma);
    }
    return acc;
}

inline void pad_to(const std::vector<fp::fe>& v, unsigned nv,
                   std::vector<fp::fe>& out) noexcept {
    out.assign(1u << nv, fp::fe_zero());
    for (unsigned t = 0; t < v.size() && t < out.size(); ++t) out[t] = v[t];
}

inline unsigned kdim(unsigned inner) noexcept {
    unsigned nv = 0; while ((1u << nv) < inner) ++nv; return nv;
}
// P23 (DEF-464): the maximum number of variables the sum-check engine admits.
// 2^24 = 16.7M elements = n = 4,096 for a square claim; 2^27 (n = 16,384) is the
// parser's memory bound. The DEF-432 parser check used a literal 24; n = 10,000
// needs 14, so the literal is not what limits the target — it is kept as the
// hostile-transcript bound and raised to 27 alongside --claim-n-max.
inline unsigned g_max_sumcheck_vars = 24;

// THE PROVER: one whole-GEMM PoUW proof
inline GemmProof prove_gemm(
    const std::vector<fp::fe>& A, const std::vector<fp::fe>& B,
    const std::vector<fp::fe>& C,
    unsigned rows, unsigned cols, unsigned inner,
    const fp::fe& gamma, const fp::fe& delta) noexcept
{
    GemmProof P;
    P.inner = inner;
    P.claim = claim_from_C(C, rows, cols, gamma, delta);
    std::vector<fp::fe> a, b, ap, bp;
    fold_witness(A, B, rows, cols, inner, gamma, delta, a, b);
    const unsigned nv = kdim(inner);
    pad_to(a, nv, ap);
    pad_to(b, nv, bp);
    P.T = sc::prove_2(nv, ap, bp);
    return P;
}

// THE VERIFIER (probe-grade binding; PCS openings at T.r = P1-18)
inline bool verify_gemm(const GemmProof& P,
                        const std::vector<fp::fe>& a_ref,
                        const std::vector<fp::fe>& b_ref) noexcept
{
    const unsigned nv = kdim(P.inner);
    std::vector<fp::fe> aref, bref;
    pad_to(a_ref, nv, aref);
    pad_to(b_ref, nv, bref);
    return (sc::verify(P.T, P.claim) == P.T.nv)
        && sc::feq(P.T.fa, sc::direct_eval(aref, P.T.r))
        && sc::feq(P.T.fb, sc::direct_eval(bref, P.T.r));
}

// ── P7 (DEF-411): THE SHAPE LAW ──────────────────────────────────────────
// A proof once carried its own rows/cols/inner and the verifier never
// checked them against the arrays:
//   - rows=0, cols=0 folds to the ZERO witness (fold_witness loops never
//     run) — a self-consistent zero-work transcript PASSED all six checks
//     against the verifier's real arrays, and the reward paid inner^3.
//   - rows=1, cols=1, inner=512 over 512-element arrays paid 512^3 for
//     512 actual MACs — work inflation by label.
//   - truncated arrays indexed out of contract.
// shape_ok is the fail-closed gate: it runs BEFORE any crypto in verify,
// overflow-safe (u32*u32 < 2^64 always), and equality-checked in both
// directions (bigger OR smaller arrays than the label both reject).
inline bool shape_ok(unsigned rows, unsigned cols, unsigned inner,
                     std::size_t a_n, std::size_t b_n, std::size_t c_n) noexcept {
    if (rows == 0 || cols == 0 || inner == 0) return false;
    const std::uint64_t ai = (std::uint64_t)rows * inner;
    const std::uint64_t bi = (std::uint64_t)inner * cols;
    const std::uint64_t ci = (std::uint64_t)rows * cols;
    return (std::uint64_t)a_n == ai && (std::uint64_t)b_n == bi
        && (std::uint64_t)c_n == ci;
}
// THE REWARD LAW (P7): the honest MAC count for a VERIFIED shape. On the
// honest square path (N,N,N) it equals the old N^3 exactly — the transition
// is reward-neutral for honest provers and lethal for label games.
inline std::uint64_t mac_count(unsigned rows, unsigned cols, unsigned inner) noexcept {
    return (std::uint64_t)rows * cols * inner;
}
// weight = MAC count of a shape-VALIDATED proof, else 0. The unvalidated
// weight(inner, proofs) is DELETED (DEF-411): the compiler enforces the
// migration of every reward site to this law.
inline std::uint64_t weight_checked(unsigned rows, unsigned cols, unsigned inner,
                                    std::size_t a_n, std::size_t b_n, std::size_t c_n,
                                    std::uint64_t proofs) noexcept {
    return shape_ok(rows, cols, inner, a_n, b_n, c_n)
         ? mac_count(rows, cols, inner) * proofs : 0;
}


// ---- P1-18 (DEC-248): the FS-bound proof --------------------------------
// Grinding kill: gamma/delta derive FROM the commitments (HSM_POUW_v1
// domain) - commitments are fixed before challenges exist, so each grind
// attempt faces fresh challenges (expected cost ~2^253).
// Split-brain kill: the verifier recomputes every commitment from the
// delivered arrays and cross-checks.
// HONEST BOUNDARY: the Phase-0 PCS is a Sponge hash (NOT homomorphic,
// NOT hiding) - the at-point Opening is production-faithful infrastructure;
// standalone witness binding (verifier holds NO arrays) lands with the
// Pedersen dual-layer (DEC-063/071). Until then direct_eval binding with
// verifier-held arrays is retained.
struct GemmProofV2 {
    fp::fe comA{}, comB{}, comC{};   // Sponge commitments
    fp::fe gamma{}, delta{};         // FS challenges (derived from the coms)
    fp::fe claim{};                  // sumcheck claim over the output
    Transcript T{};                  // the degree-2 sumcheck transcript
    pcs::Opening O{};                // at-point opening at T.r (infrastructure)
    unsigned rows{}, cols{}, inner{};
};

inline void fs_challenges(const fp::fe& comA, const fp::fe& comB,
                          const fp::fe& comC,
                          unsigned rows, unsigned cols, unsigned inner,
                          fp::fe& gamma, fp::fe& delta) noexcept {
    // P7 (DEF-411b): the dims ride the challenges — the shape is FS-BOUND.
    // A proof cannot be re-labelled with a different (rows,cols,inner)
    // after the fact: any relabel changes gamma/delta and the transcript
    // dies at the sumcheck. Before this law the shape was naked metadata
    // riding next to a proof that never mentioned it.
    const fp::fe s = poseidon3(dom::Dom::HSM_POUW_v1,
        poseidon3(dom::Dom::HSM_POUW_v1, fp::fe_from_u64(rows), fp::fe_from_u64(cols)),
        fp::fe_from_u64(inner));
    // DEF-478 (external review, 2027-01-02): BOTH challenges depend on ALL
    // THREE commitments. gamma used to be a function of comA and comB only;
    // the prover knows those before it chooses the output, so it could pick
    // a wrong C whose gamma/delta fold equals the true product's fold. comC
    // binds the output before any challenge exists; the grinding argument
    // (commitments fixed first, fresh challenges per attempt) now holds.
    const fp::fe root = poseidon3(dom::Dom::HSM_POUW_v1,
        poseidon3(dom::Dom::HSM_POUW_v1, comA, comB),
        poseidon3(dom::Dom::HSM_POUW_v1, comC, s));
    // A zero challenge degenerates the fold to one row / one column
    // (probability 2^-255 per challenge); re-derive with a fresh domain tag
    // rather than accept a degenerate transcript.
    for (std::uint64_t nonce = 0;; ++nonce) {
        gamma = poseidon3(dom::Dom::HSM_POUW_v1, root, fp::fe_from_u64(2 * nonce + 1));
        delta = poseidon3(dom::Dom::HSM_POUW_v1, root, fp::fe_from_u64(2 * nonce + 2));
        if (!fp::fe_is_zero(gamma) && !fp::fe_is_zero(delta)) return;
    }
}

// P20 (DEF-446): THE CHALLENGE LAW. The three array commitments exist for two
// reasons only: the FS challenges must derive from values fixed BEFORE the
// challenges exist (the grinding kill), and the verifier must recompute them
// from its own arrays (the split-brain kill). Nothing in the sumcheck's
// soundness depends on WHICH collision-resistant function computes them.
//   "sponge" (the DEFAULT, bit-identical to every earlier receipt): a Poseidon
//            sponge over the array — measured 3 x 106 ms at n = 65, i.e. 99% of
//            the verifier's cost and 96% of the prover's.
//   "sha2":  SHA-256("HSM_POUW_COMMIT_v2|" || le32(count) || canonical LE bytes)
//            mapped into the field by rejection sampling (the decree-map
//            pattern) — ~1/200 of the cost; a grinding attempt needs a SHA-256
//            collision. The proof format is unchanged (a commitment is a field
//            element either way); a prover and a verifier on different laws
//            disagree on comA and the proof FAILS (fail-closed, never silent).
inline const char* g_challenge_law = "sponge";
inline fp::fe commit_sha2(const std::vector<fp::fe>& evals) noexcept {
    // P23 (DEF-463): the SAME message as before, byte for byte (the result is
    // bit-identical — pinned by the golden vectors and the sha2 receipts), hashed
    // without re-reading it on every rejection. The P20 code copied the whole
    // buffer and re-hashed all of it once per nonce (expected 4 times: p/2^256 =
    // 0.25) and appended the body one push_back at a time. Measured at n = 1024
    // (3 x 32 MB of body): 1,430 ms -> see receipt_economic_feasibility.json.
    static constexpr char TAG[] = "HSM_POUW_COMMIT_v2|";
    const std::size_t body_len = (sizeof(TAG) - 1) + 4 + 32 * evals.size();
    std::vector<std::uint8_t> buf(body_len);
    std::size_t o = 0;
    std::memcpy(buf.data() + o, TAG, sizeof(TAG) - 1); o += sizeof(TAG) - 1;
    const std::uint32_t cnt = (std::uint32_t)evals.size();
    for (int k = 0; k < 4; ++k) buf[o++] = (std::uint8_t)(cnt >> (8 * k));
    for (const auto& e : evals) {
        fp::fe_to_le_bytes(e, reinterpret_cast<std::byte*>(buf.data() + o));   // canonical LE (Montgomery stripped)
        o += 32;
    }
    // absorb the body ONCE; every nonce resumes from a copy of that state
    digest::Sha256 body;
    body.update(buf.data(), buf.size());
    for (std::uint64_t nonce = 0;; ++nonce) {
        std::uint8_t tail[8];
        for (int k = 0; k < 8; ++k) tail[k] = (std::uint8_t)(nonce >> (8 * k));
        digest::Sha256 h = body;                     // the midstate copy (a few hundred bytes)
        h.update(tail, 8);
        std::uint8_t dig[32];
        h.finish(dig);
        std::byte bb[32];
        for (int i = 0; i < 32; ++i) bb[i] = std::byte(dig[i]);
        const auto r = fp::fe_from_le_bytes(bb);
        if (r.ok) return r.value;
    }
}
inline fp::fe array_commit(const std::vector<fp::fe>& evals) noexcept {
    return (std::strcmp(g_challenge_law, "sha2") == 0) ? commit_sha2(evals) : pcs::commit(evals);
}

inline GemmProofV2 prove_gemm_v2(
    const std::vector<fp::fe>& A, const std::vector<fp::fe>& B,
    const std::vector<fp::fe>& C,
    unsigned rows, unsigned cols, unsigned inner) noexcept
{
    GemmProofV2 P;
    P.rows = rows; P.cols = cols; P.inner = inner;
    // P7 (DEF-411): the prover refuses a malformed shape outright — the
    // returned all-zero proof cannot verify (verify's shape gate rejects).
    if (!shape_ok(rows, cols, inner, A.size(), B.size(), C.size()))
        return GemmProofV2{};
    P.comA = array_commit(A);
    P.comB = array_commit(B);
    P.comC = array_commit(C);
    fs_challenges(P.comA, P.comB, P.comC, rows, cols, inner, P.gamma, P.delta);
    P.claim = claim_from_C(C, rows, cols, P.gamma, P.delta);
    std::vector<fp::fe> a, b, ap, bp;
    fold_witness(A, B, rows, cols, inner, P.gamma, P.delta, a, b);
    const unsigned nv = kdim(inner);
    pad_to(a, nv, ap); pad_to(b, nv, bp);
    P.T = sc::prove_2(nv, ap, bp);
    P.O = pcs::open_2_at(ap, bp, P.T.r);
    return P;
}

// forward declarations: the direct check (7) of verify_gemm_v2 uses the
// P24 Freivalds primitives defined below (DEF-469).
inline void freivalds_challenges_fs(const fp::fe& comA, const fp::fe& comB,
                                    const fp::fe& comC,
                                    unsigned rows, unsigned cols, unsigned inner,
                                    std::vector<fp::fe>& r_out) noexcept;
inline bool verify_freivalds_at(const std::vector<fp::fe>& A,
                                const std::vector<fp::fe>& B,
                                const std::vector<fp::fe>& C,
                                unsigned rows, unsigned cols, unsigned inner,
                                const std::vector<fp::fe>& r) noexcept;

inline bool verify_gemm_v2(const GemmProofV2& P,
                           const std::vector<fp::fe>& A_ref,
                           const std::vector<fp::fe>& B_ref,
                           const std::vector<fp::fe>& C_delivered) noexcept
{
    // (0) P7 (DEF-411): THE SHAPE GATE — before any crypto, any indexing.
    // Zero dims (the zero-work transcript class), dimension/length
    // mismatches (the work-inflation label game), and truncated arrays
    // die HERE, fail-closed.
    if (!shape_ok(P.rows, P.cols, P.inner,
                  A_ref.size(), B_ref.size(), C_delivered.size())) return false;
    // (0b) DEF-479 (external review): THE TRANSCRIPT SHAPE IS DICTATED BY THE
    // DIMENSIONS, never by the proof. The sum-check over the k-index has
    // kdim(inner) rounds of degree 2, the opening has the same shape. The
    // verifier used to take T.nv from the proof: a ZERO-round transcript
    // (T.nv = T.O.nv = 0, fa*fb = claim) verified a rank-1 stand-in
    // (row sums x column sums) for the product with every cell wrong. The
    // wire parser already derived nv from the shape (DEF-432); the library
    // call did not. Checked here, before any crypto, for every caller.
    {
        const unsigned want = kdim(P.inner);
        if (P.T.nv != want || P.T.d != 2u
            || P.T.claims.size() != (std::size_t)want + 1u || P.T.evals.size() != want
            || P.T.r.size() != want
            || P.O.nv != want || P.O.d != 2u
            || P.O.claims.size() != (std::size_t)want + 1u || P.O.evals.size() != want)
            return false;
    }
    // (1) commitment cross-checks - the split-brain kill
    if (!sc::feq(P.comA, array_commit(A_ref)))       return false;
    if (!sc::feq(P.comB, array_commit(B_ref)))       return false;
    if (!sc::feq(P.comC, array_commit(C_delivered))) return false;
    // (2) FS recompute - the grinding kill (P7: shape-bound challenges)
    fp::fe g{}, d{};
    fs_challenges(P.comA, P.comB, P.comC, P.rows, P.cols, P.inner, g, d);
    if (!sc::feq(g, P.gamma) || !sc::feq(d, P.delta)) return false;
    // (3) output binding
    if (!sc::feq(P.claim, claim_from_C(C_delivered, P.rows, P.cols, g, d)))
        return false;
    // (4) identity - CA-R170-conformant accept (== T.nv, never != 0)
    if (sc::verify(P.T, P.claim) != P.T.nv) return false;
    // (5) at-point opening: internal consistency + agrees with the transcript
    if (pcs::verify_at(P.O, P.T.claims[0], P.T.r) != P.O.nv) return false;
    if (!sc::feq(P.O.fa, P.T.fa) || !sc::feq(P.O.fb, P.T.fb)) return false;
    // (6) witness binding (direct_eval, verifier-held arrays; dual-layer = P1-19)
    const unsigned nv = kdim(P.inner);
    std::vector<fp::fe> a, b, aref, bref;
    fold_witness(A_ref, B_ref, P.rows, P.cols, P.inner, g, d, a, b);
    pad_to(a, nv, aref); pad_to(b, nv, bref);
    if (!sc::feq(P.T.fa, sc::direct_eval(aref, P.T.r))
        || !sc::feq(P.T.fb, sc::direct_eval(bref, P.T.r))) return false;
    // (7) DEF-479: THE DIRECT CHECK. While the verifier holds A, B and C it
    // checks the product itself — Freivalds C*x = A*(B*x) with x derived by
    // SHA-256 from the three commitments this proof has just been bound to
    // (and the shape), so x is fixed only after the output is. Algebra
    // independent of the sumcheck and a hash independent of Poseidon: a
    // wrong output must now fool two different checks. Deterministic — every
    // node derives the same x and reaches the same verdict.
    std::vector<fp::fe> x;
    freivalds_challenges_fs(P.comA, P.comB, P.comC, P.rows, P.cols, P.inner, x);
    return verify_freivalds_at(A_ref, B_ref, C_delivered, P.rows, P.cols, P.inner, x);
}


// ---- P1-19 (DEC-263): the externally-submittable verifier (v3) ----
// The last PoUW asterisk dies: verify_gemm_v2 required a_ref/b_ref from
// the verifier's own recomputation - useless for external submissions.
// v3 binds the SUBMITTED arrays to the REGISTERED model via Pedersen
// vector commitments (per-position distinct bases, CA-R187), then runs
// the FULL v2 chain on the submission. The verifier NEVER performs the
// n^3 multiply. Honest boundary: O(n^2) submission bandwidth; succinct
// no-submission binding = the homomorphic fold (P1-22, DEC-071).
inline bool ped_eq(const g2v::PtV& P, const g2v::PtV& Q) noexcept {
    g2v::PtV NQ;
    NQ.x = Q.x; NQ.y = fq::fev_sub(fq::fev_zero(), Q.y); NQ.z = Q.z;
    return fq::fev_is_zero(g2v::Vadd(P, NQ).z);   // P + (-Q) == inf <=> P == Q (fq/fev: CA-R117)
}

inline bool verify_gemm_v3(const GemmProofV2& P,
                           const std::vector<fp::fe>& A_sub,
                           const std::vector<fp::fe>& B_sub,
                           const std::vector<fp::fe>& C_sub,
                           const g2v::PtV& regA, const g2v::PtV& regB,
                           const g2v::PtV& regC,
                           const std::uint64_t r_pub[4],
                           const std::uint64_t ORDER[4]) noexcept
{
    // (0) registration binding - the front door. A SELF-CONSISTENT proof
    // over a DOCTORED model dies here and only here ([P3-fakeA]).
    // P7 (DEF-411c): the OUTPUT rides the registration too. The v2 chain's
    // sumcheck identity already binds C to the witness (a fabricated C'
    // that is not A'xB' dies at the identity), but the OLD v3 law never
    // bound C to the REGISTERED MODEL: an honest proof over a SUBSTITUTED
    // output (real A'xB', a different B than the registered model uses)
    // passed the whole chain — real work, WRONG model, full reward. regC
    // closes the last unregistered surface: the rewarded output is THE
    // registered model's output, element for element.
    if (!ped_eq(pedv::commit_vec(A_sub, r_pub, ORDER), regA)) return false;
    if (!ped_eq(pedv::commit_vec(B_sub, r_pub, ORDER), regB)) return false;
    if (!ped_eq(pedv::commit_vec(C_sub, r_pub, ORDER), regC)) return false;
    // (1..6) the full v2 chain on the submitted arrays
    return verify_gemm_v2(P, A_sub, B_sub, C_sub);
}

// ---- P24: Secure Field Freivalds Verification (CSPRNG & Commitment-Bound FS) ----
// Checks C == A * B over F_p in O(r*c + k*c + r*k) field operations with soundness
// error <= 1/p per round when r in F_p^{cols} has unpredictable uniform coordinates.
// Replaces any fixed/predictable vector (which has a dim r*(c-1) >= 1 right nullspace
// and soundness error 1 against adversarial C' = A*B + D with D*r = 0).
inline void freivalds_challenges_fs(const fp::fe& comA, const fp::fe& comB,
                                    const fp::fe& comC,
                                    unsigned rows, unsigned cols, unsigned inner,
                                    std::vector<fp::fe>& r_out) noexcept {
    static constexpr char SEED_TAG[] = "HSM_FREIVALDS_SEED_v1|";
    static constexpr char CHAL_TAG[] = "HSM_FREIVALDS_CHAL_v1|";
    std::uint8_t sbuf[(sizeof(SEED_TAG) - 1) + 12 + 96];
    std::size_t o = 0;
    std::memcpy(sbuf + o, SEED_TAG, sizeof(SEED_TAG) - 1); o += sizeof(SEED_TAG) - 1;
    auto put32 = [&](unsigned v) {
        for (int k = 0; k < 4; ++k) sbuf[o++] = (std::uint8_t)(v >> (8 * k));
    };
    put32(rows); put32(cols); put32(inner);
    fp::fe_to_le_bytes(comA, reinterpret_cast<std::byte*>(sbuf + o)); o += 32;
    fp::fe_to_le_bytes(comB, reinterpret_cast<std::byte*>(sbuf + o)); o += 32;
    fp::fe_to_le_bytes(comC, reinterpret_cast<std::byte*>(sbuf + o)); o += 32;
    std::uint8_t seed[32];
    digest::sha256(sbuf, sizeof(sbuf), seed);

    digest::Sha256 base;
    base.update(reinterpret_cast<const std::uint8_t*>(CHAL_TAG), sizeof(CHAL_TAG) - 1);
    base.update(seed, 32);

    r_out.resize(cols);
    for (unsigned j = 0; j < cols; ++j) {
        std::uint8_t jle[4];
        for (int k = 0; k < 4; ++k) jle[k] = (std::uint8_t)(j >> (8 * k));
        digest::Sha256 hj = base;
        hj.update(jle, 4);
        for (std::uint64_t nonce = 0;; ++nonce) {
            std::uint8_t nle[8], dig[32];
            for (int k = 0; k < 8; ++k) nle[k] = (std::uint8_t)(nonce >> (8 * k));
            digest::Sha256 h = hj;
            h.update(nle, 8);
            h.finish(dig);
            std::byte bb[32];
            for (int i = 0; i < 32; ++i) bb[i] = std::byte(dig[i]);
            const auto fev = fp::fe_from_le_bytes(bb);
            if (fev.ok) { r_out[j] = fev.value; break; }
        }
    }
}

inline bool freivalds_challenges_csprng(unsigned cols, std::vector<fp::fe>& r_out) noexcept {
    r_out.clear();
    if (cols == 0) return false;
    std::FILE* ur = std::fopen("/dev/urandom", "rb");
    if (!ur) return false;
    r_out.resize(cols);
    std::byte bb[32];
    for (unsigned j = 0; j < cols; ++j) {
        for (;;) {
            if (std::fread(bb, 1, 32, ur) != 32) {
                std::fclose(ur);
                r_out.clear();
                return false;
            }
            const auto fev = fp::fe_from_le_bytes(bb);
            if (fev.ok) { r_out[j] = fev.value; break; }
        }
    }
    std::fclose(ur);
    return true;
}

inline bool verify_freivalds_at(const std::vector<fp::fe>& A,
                                const std::vector<fp::fe>& B,
                                const std::vector<fp::fe>& C,
                                unsigned rows, unsigned cols, unsigned inner,
                                const std::vector<fp::fe>& r) noexcept {
    if (!shape_ok(rows, cols, inner, A.size(), B.size(), C.size())) return false;
    if (r.size() != cols) return false;
    std::vector<fp::fe> br(inner, fp::fe_zero());
    for (unsigned k = 0; k < inner; ++k) {
        fp::fe acc = fp::fe_zero();
        const std::size_t row_off = (std::size_t)k * cols;
        for (unsigned j = 0; j < cols; ++j)
            acc = fp::fe_add(acc, fp::fe_mul(B[row_off + j], r[j]));
        br[k] = acc;
    }
    for (unsigned i = 0; i < rows; ++i) {
        fp::fe abr_i = fp::fe_zero();
        const std::size_t a_off = (std::size_t)i * inner;
        for (unsigned k = 0; k < inner; ++k)
            abr_i = fp::fe_add(abr_i, fp::fe_mul(A[a_off + k], br[k]));
        fp::fe cr_i = fp::fe_zero();
        const std::size_t c_off = (std::size_t)i * cols;
        for (unsigned j = 0; j < cols; ++j)
            cr_i = fp::fe_add(cr_i, fp::fe_mul(C[c_off + j], r[j]));
        if (!sc::feq(abr_i, cr_i)) return false;
    }
    return true;
}

inline bool verify_freivalds_fs_precommitted(const std::vector<fp::fe>& A,
                                             const std::vector<fp::fe>& B,
                                             const std::vector<fp::fe>& C,
                                             const fp::fe& comA,
                                             const fp::fe& comB,
                                             unsigned rows, unsigned cols, unsigned inner) noexcept {
    if (!shape_ok(rows, cols, inner, A.size(), B.size(), C.size())) return false;
    const fp::fe comC = array_commit(C);
    std::vector<fp::fe> r;
    freivalds_challenges_fs(comA, comB, comC, rows, cols, inner, r);
    return verify_freivalds_at(A, B, C, rows, cols, inner, r);
}

inline bool verify_freivalds_fs(const std::vector<fp::fe>& A,
                                const std::vector<fp::fe>& B,
                                const std::vector<fp::fe>& C,
                                unsigned rows, unsigned cols, unsigned inner) noexcept {
    if (!shape_ok(rows, cols, inner, A.size(), B.size(), C.size())) return false;
    const fp::fe comA = array_commit(A);
    const fp::fe comB = array_commit(B);
    return verify_freivalds_fs_precommitted(A, B, C, comA, comB, rows, cols, inner);
}

inline bool verify_freivalds_csprng(const std::vector<fp::fe>& A,
                                    const std::vector<fp::fe>& B,
                                    const std::vector<fp::fe>& C,
                                    unsigned rows, unsigned cols, unsigned inner) noexcept {
    if (!shape_ok(rows, cols, inner, A.size(), B.size(), C.size())) return false;
    std::vector<fp::fe> r;
    if (!freivalds_challenges_csprng(cols, r)) return false;
    return verify_freivalds_at(A, B, C, rows, cols, inner, r);
}
} // namespace hsma::pouw
