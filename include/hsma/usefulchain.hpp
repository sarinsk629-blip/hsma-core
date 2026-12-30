#pragma once
// HSMA :: usefulchain.hpp - DEF-428 (the CHAIN LAW) + DEF-429 (the SHAPE LAW).
//
// P13, per the independent review's exact milestone directive ("P13 —
// Proof-carrying inference with node-enforced graph integrity"):
//
//   [DEF-428] "Make the node itself enforce that layer-2 inputs are derived
//    from the verified layer-1 outputs." P12's honest boundary was that
//    b2 == relu(C1) was CLIENT-pinned (threat-model residual #5). THIS law
//    moves the chain edge INTO the node:
//
//      at parent SETTLEMENT (the verifier holds the recomputed C): the node
//      commits the VERIFIED result under three DERIVATION ops
//        identity  : the result bytes as-is
//        relu      : elementwise ReLU over the SIGNED field interpretation
//        transpose : the row-major transpose of the result matrix
//      chain_commitment(op) = SHA256("HSMA/POUW/CHAIN-<OP>/v1" || le32(n) || op_bytes)
//      keyed by the parent's v1 CONTENT identity (content_identity(n, ic)) in a
//      process-persistent registry (g_chain_commits, explorer.hpp — the same
//      lifetime discipline as g_content_settled: never cleared by the epoch
//      ceremony).
//
//      at CHILD ADMISSION (the submit gate) and CHILD SETTLEMENT (re-derived
//      from the verifier-held bytes — the paperwork is never trusted on its
//      own): a claim may declare up to TWO chain edges, one per operand side:
//        "chain_a_parent"(64-hex parent content id) + "chain_a_op" — the
//          claim's field 'a' MUST equal op(parent's verified result)
//        "chain_b_parent"(64-hex) + "chain_b_op" — same for field 'b'
//      A declared edge the node cannot re-derive is a FAIL-CLOSED rejection
//      (400 at the door, no work id consumed) or a ZERO settlement named
//      CHAIN_BROKEN (CA-R401: derive-or-refuse, never a pass).
//
//    Signed interpretation (the law's exact arithmetic, matching the client):
//    an element's canonical value v in [0,p) denotes the signed integer
//    v   if v <= (p-1)/2,
//    v-p otherwise (negative). ReLU keeps v for v <= half (v >= 0 there) and
//    emits 0 otherwise. For the model's integer domain (pixels x int8 weights,
//    |z| < 2^21) both interpretations agree EXACTLY — the client's numpy relu
//    and the node's limb compare produce the same bytes, pinned in test_step76.
//
//   [DEF-429] "Remove artificial zero-padding reward inflation through
//    variable-shape claims." The P12 readout settled the PADDED shape n^3 =
//    274,625 MACs while its semantic work was 10x65x65 = 42,250. THIS law:
//      a claim may declare "rows_m" (1 <= m <= n): the node VERIFIES that rows
//      [m, n) of the canonical field 'a' are EXACTLY ZERO (a cheater declaring
//      a small m over a full matrix is a hard 400) and the settlement credits
//      the SEMANTIC arithmetic m*n*n — under the LOUD --shape-law exact flag
//      (default padded = the historical n^3 law unchanged; declaring rows_m on
//      a padded-law node is a loud 400, never a silent downgrade — CA-R398
//      discipline). The epoch-header TAIL LAW extends for exact-law nodes
//      (tail_law_ok_v2 in usefulwork.hpp: the per-claim semantic floor drops
//      from 65^3 to 65^2 = one honest row); the migration is versioned in the
//      DEC register, not silent.
//
//    What the chain law does NOT prove (stated, not blurred): the registry is
//    node-local (restart window T2 / cross-node T3 unchanged until 5.1-5.4);
//    P14 (DEF-431) added the FOURTH committed derivation — the CERTIFIED
//    QUANTIZED-SOFTMAX op, an exact integer law (see the table + law below) —
//    so the attention path's softmax hop is now NODE-ENFORCED. LayerNorm (and
//    any other nonlinear op) still has no node-side re-derivation here — a
//    child claim whose input crossed such an op is honestly client-pinned,
//    the certified-LayerNorm path stays future work. Registration of DERIVED
//    models/datasets stays Sybil-open (P1.5).
//
//    P14 (DEF-430) — the REGISTRY BOUNDS law (review packet Q5 answered with
//    implementation, not prose): the no-expiry, no-bound registry was a
//    memory/DoS surface (commitment inflation by junk parents). The law now:
//      [eligibility] a settled claim becomes a chain parent IFF it settled
//        CREDIT (uw > 0 — chain_parent_eligible). A 0-credit event (duplicate,
//        broken edge, unprovenanced junk under strict) NO LONGER grows the
//        registry; its math stays verifiable by resubmission, and a duplicate
//        loses nothing (its parent entry already exists — same content
//        identity, first-write-wins).
//      [cap]        --chain-cap N (default 65536 entries ≈ 13 MB): at cap a
//        NEW commitment is refused LOUDLY (chain_admission -> CHAIN_CAP_REACHED,
//        counter in /verifier); the claim settles normally but cannot become
//        a parent.
//      [quota]      --chain-quota-epoch N (default 4096 admissions/epoch,
//        reset by the ceremony): the per-epoch inflation bound.
//      [retention]  --chain-retention-epochs K (default 0 = the P13 no-expiry
//        law BIT-FOR-BIT unchanged — CA-R398): K >= 1 makes an edge against a
//        parent whose entry is older than K settled epochs a named EXPIRED
//        failure (fail-closed 400 / zero-credit CHAIN_BROKEN, never silent).
//      [status]     edge_check names WHICH failure: OK / UNKNOWN_PARENT /
//        EXPIRED / MISMATCH — the admission 400 and the settlement zero both
//        carry the status, never a bare "no".
//
// Float-free, allocation-light, pure digest::sha256 — every commitment has a
// one-line pure-Python mirror (test_step76 pins hardcoded cross-language
// fixtures for the relu/half-point edges + the three P13 ops; test_step78
// pins the certified-softmax law the same way).

#include <hsma/usefulwork.hpp>
#include <hsma/fe.hpp>
#include <pallas_params_gen.hpp>
#include <array>
#include <cstring>
#include <vector>

namespace hsma::usefulchain {

// (1) the signed-interpretation half point: half = (p-1)/2 as canonical limbs.
// p is ODD so (p-1)/2 is exact. LE limb order: l[0] low .. l[3] high.
inline std::array<std::uint64_t, 4> half_modulus() noexcept {
    std::array<std::uint64_t, 4> half = pallas_gen::MOD;
    // half = (MOD - 1) >> 1 (MOD > 1, odd)
    std::array<std::uint64_t, 4> one = {1ull, 0ull, 0ull, 0ull};
    fp::sub_assumed(half.data(), pallas_gen::MOD.data(), one.data());
    for (int i = 0; i < 3; ++i)
        half[i] = (half[i] >> 1) | (half[i + 1] << 63);
    half[3] >>= 1;
    return half;
}

// (2) DEF-428: the node-side ReLU over a field element. v = canonical value;
// signed(v) = v if v <= half else v - p (< 0 there); relu keeps v when
// v <= half (v >= 0) and emits 0 otherwise. The returned fe is the MONTGOMERY
// form of the relu value (x itself when kept — fe_to_le_bytes canonicalizes).
inline fp::fe relu_fe(const fp::fe& x) noexcept {
    static const std::array<std::uint64_t, 4> half = half_modulus();
    const fp::fe c = fp::fe_to_canonical(x);
    if (fp::geq(half.data(), c.l.data())) return x;   // v >= 0: keep
    return fp::fe_zero();                              // v < 0: relu -> 0
}

// ── DEF-431: the certified table + the exact integer row law ────────────
inline constexpr unsigned SOFTMAX_SCALE_SHIFT = 15;
inline constexpr std::uint64_t SOFTMAX_SCALE = 1ull << SOFTMAX_SCALE_SHIFT;   // 32768
inline constexpr unsigned SOFTMAX_TABLE_MAX = 64;   // d beyond this: numer 0

// CERT_EXP[k] = round(exp(-k) * 2^32), k = 0..64 (hardcoded; pinned against
// hardcoded pure-Python mirrors in test_step78). k >= 1 values are irrational
// — no rounding-mode ambiguity; entries k >= 24 round to 0 (stated above).
inline constexpr std::array<std::uint64_t, SOFTMAX_TABLE_MAX + 1> CERT_EXP = {
    // k = 0..22 (the nonzero entries; k >= 23 rounds to 0)
    4294967296ull, 1580030169ull, 581260615ull,   213833830ull,
    78665070ull,   28939262ull,   10646160ull,   3916503ull,
    1440801ull,    530041ull,     194991ull,     71733ull,
    26389ull,      9708ull,       3571ull,       1314ull,
    483ull,        178ull,        65ull,         24ull,
    9ull,          3ull,          1ull,
    // k = 23..64 (42 zeros)
    0ull, 0ull, 0ull, 0ull, 0ull, 0ull, 0ull,
    0ull, 0ull, 0ull, 0ull, 0ull, 0ull, 0ull,
    0ull, 0ull, 0ull, 0ull, 0ull, 0ull, 0ull,
    0ull, 0ull, 0ull, 0ull, 0ull, 0ull, 0ull,
    0ull, 0ull, 0ull, 0ull, 0ull, 0ull, 0ull,
    0ull, 0ull, 0ull, 0ull, 0ull, 0ull, 0ull,
};

// limb helpers over canonical 4-limb LE magnitudes (all pure integer).
inline int limbs_cmp(const std::array<std::uint64_t, 4>& a,
                     const std::array<std::uint64_t, 4>& b) noexcept {
    for (int i = 3; i >= 0; --i) {
        if (a[(std::size_t)i] != b[(std::size_t)i]) return a[(std::size_t)i] < b[(std::size_t)i] ? -1 : 1;
    }
    return 0;
}
// mag = MOD - c (the magnitude of a negative signed value; c < MOD always)
inline void limbs_negate(const std::array<std::uint64_t, 4>& c,
                         std::array<std::uint64_t, 4>& mag) noexcept {
    fp::sub_assumed(mag.data(), pallas_gen::MOD.data(), c.data());
}
// d = big - small (limb-exact, big >= small, no overflow: borrow tracked
// without ever adding to a limb)
inline void limbs_sub(const std::array<std::uint64_t, 4>& big,
                      const std::array<std::uint64_t, 4>& small,
                      std::array<std::uint64_t, 4>& d) noexcept {
    std::uint64_t borrow = 0;
    for (int i = 0; i < 4; ++i) {
        const std::uint64_t bi = big[(std::size_t)i];
        const std::uint64_t si = small[(std::size_t)i];
        const std::uint64_t b1 = bi - si;                 // wraps iff bi < si
        d[(std::size_t)i] = b1 - borrow;                  // wraps iff b1 == 0 && borrow
        borrow = (bi < si || (borrow == 1ull && bi == si)) ? 1ull : 0ull;
    }
}
inline void limbs_add(const std::array<std::uint64_t, 4>& a,
                      const std::array<std::uint64_t, 4>& b,
                      std::array<std::uint64_t, 5>& d) noexcept {
    std::uint64_t carry = 0;
    for (int i = 0; i < 4; ++i) {
        const std::uint64_t ai = a[(std::size_t)i];
        const std::uint64_t t = ai + b[(std::size_t)i];
        const std::uint64_t t2 = t + carry;
        d[(std::size_t)i] = t2;
        carry = (t < ai) ? 1ull : ((t2 < t) ? 1ull : 0ull);
    }
    d[4] = carry;
}
// canonical i128 -> Montgomery fe (for the LayerNorm law's signed outputs;
// the law bounds |out| < 2^47, far below p, so the conversion is exact)
inline fp::fe fe_from_canonical_i128(__int128 v) noexcept {
    // v in [0, p): split to two u64 limbs
    std::uint64_t lo = (std::uint64_t)(std::uint64_t)v;
    std::uint64_t hi = (std::uint64_t)((unsigned __int128)v >> 64);
    return fp::fe_from_canonical_limbs(std::array<std::uint64_t, 4>{lo, hi, 0ull, 0ull});
}
// the signed decomposition: neg = v < 0 (canonical c > half), mag = |v|
inline void signed_decompose(const fp::fe& x, bool& neg,
                             std::array<std::uint64_t, 4>& mag) noexcept {
    static const std::array<std::uint64_t, 4> half = half_modulus();
    const fp::fe c = fp::fe_to_canonical(x);
    neg = !fp::geq(half.data(), c.l.data());
    if (neg) limbs_negate(c.l, mag);
    else mag = c.l;
}

// P18 (UBSan finding): read a canonical element as a signed integer ONLY
// when its magnitude fits 64 bits. Returns false (v = 0) otherwise. The
// earlier readers did `v = (v << 64) | limb` over all four limbs — for a
// value above 2^64 that shift is signed overflow (UB) in exactly the
// out-of-domain path the DEGENERATE marker exists for. Only limb 0 is ever
// shifted here, so no shift can overflow.
inline bool signed_small(const fp::fe& x, __int128& v) noexcept {
    bool neg = false;
    std::array<std::uint64_t, 4> mag{};
    signed_decompose(x, neg, mag);
    if ((mag[1] | mag[2] | mag[3]) != 0ull) { v = 0; return false; }
    v = (__int128)mag[0];
    if (neg) v = -v;
    return true;
}
// signed compare of two decomposed values
inline bool signed_less(bool negA, const std::array<std::uint64_t, 4>& magA,
                        bool negB, const std::array<std::uint64_t, 4>& magB) noexcept {
    if (negA != negB) return negA;                   // any negative < any positive
    const int c = limbs_cmp(magA, magB);
    return negA ? (c > 0) : (c < 0);                 // negatives: bigger |v| = smaller v
}
// numer(d) for a canonical 4-limb difference (or 5-limb add): 0 past the table
template <std::size_t N>
inline std::uint64_t softmax_numer(const std::array<std::uint64_t, N>& d) noexcept {
    for (std::size_t i = 1; i < N; ++i) if (d[i] != 0) return 0ull;   // d > 2^64 - 1
    return d[0] <= (std::uint64_t)SOFTMAX_TABLE_MAX ? CERT_EXP[d[0]] : 0ull;
}
// THE ROW LAW (steps 1-5 of the DEF-431 statement): writes n output LE bytes
// (32B each) for the row [row0, row0 + n) of C. TWO passes: pass 1 finds the
// signed max and collects every numer_i AND the FULL-row denominator; pass 2
// rounds each output against the TOTAL denominator (the law's denom is the
// row sum, never a prefix). Returns false only on the unreachable degenerate
// guard (denominator zero — cannot happen: the max element always contributes
// CERT_EXP[0] = 2^32).
inline bool softmax_row_bytes(const std::vector<fp::fe>& C, std::size_t row0,
                              unsigned n, std::uint8_t* out32) noexcept {
    if (n == 0 || row0 + n > C.size()) return false;
    bool mneg = false;
    std::array<std::uint64_t, 4> mmag{};
    signed_decompose(C[row0], mneg, mmag);
    for (unsigned k = 1; k < n; ++k) {
        bool neg = false;
        std::array<std::uint64_t, 4> mag{};
        signed_decompose(C[row0 + k], neg, mag);
        if (signed_less(mneg, mmag, neg, mag)) { mneg = neg; mmag = mag; }
    }
    // pass 1: numer_i for every element + the FULL denominator
    std::vector<std::uint64_t> nums((std::size_t)n, 0);
    std::uint64_t denom = 0;
    for (unsigned k = 0; k < n; ++k) {
        bool neg = false;
        std::array<std::uint64_t, 4> mag{};
        signed_decompose(C[row0 + k], neg, mag);
        std::uint64_t numer = 0;
        if (neg == mneg && limbs_cmp(mag, mmag) == 0) {
            numer = CERT_EXP[0];                                   // d = 0 (the max)
        } else if (mneg == false && neg == true) {
            std::array<std::uint64_t, 5> d{};                      // d = mag_m + |s|
            limbs_add(mmag, mag, d);
            numer = softmax_numer(d);
        } else {
            // same sign: d = |mag_m - mag_s| (bigger magnitude minus smaller;
            // for negatives the max has the SMALLER magnitude)
            const auto& big = (mneg ? mag : mmag);
            const auto& small = (mneg ? mmag : mag);
            std::array<std::uint64_t, 4> d{};
            limbs_sub(big, small, d);
            numer = softmax_numer(d);
        }
        nums[k] = numer;
        denom += numer;
    }
    // pass 2: round against the TOTAL denominator (round-half-up, exact int)
    for (unsigned k = 0; k < n; ++k) {
        const std::uint64_t scaled = 2ull * SOFTMAX_SCALE * nums[k];   // <= 2^48
        const std::uint64_t out_i = (denom != 0) ? (scaled + denom) / (2ull * denom) : 0ull;
        const fp::fe ofe = fp::fe_from_u64(out_i);
        fp::fe_to_le_bytes(ofe, reinterpret_cast<std::byte*>(out32 + (std::size_t)k * 32));
    }
    return true;
}

// (3) the derivation ops. op(C) -> canonical LE bytes (n*n elements, 32B each).
// C is the VERIFIED result matrix (row-major, Montgomery domain).
//
// ── P14 (DEF-431): the CERTIFIED QUANTIZED-SOFTMAX op ────────────────────
// Added per review-packet question Q7's own rule ("any OTHER op added to the
// chain registry must state its integer law THIS explicitly BEFORE
// implementation"). THE LAW, stated exactly, float-free (DEC-090):
//
//   Input : one ROW of n canonical field elements, each read under the SAME
//           signed interpretation as relu (canonical v denotes the signed
//           integer v if v <= (p-1)/2, else v-p).
//   Step 1: m = the signed maximum of the row.
//   Step 2: d_i = m - s_i >= 0 for every element (an exact integer
//           difference; limb-exact, no modular wrap — the DIFFERENCE of two
//           signed values, not a field subtraction).
//   Step 3: numer_i = CERT_EXP[d_i] if d_i <= 64, else 0. CERT_EXP[k] is the
//           HARDCODED certified table round(exp(-k) * 2^32) for k = 0..64
//           (irrational values for k >= 1 — no rounding-mode ambiguity; the
//           table is pinned against hardcoded pure-Python mirrors in
//           test_step78 exactly like the half-point limbs are in step76).
//           Entries with d_i > 22 round to zero naturally (e^-23 * 2^15 < 1/2
//           at the output scale) — the table and the float law agree.
//   Step 4: denom = sum_i numer_i (>= 2^32: the max element always
//           contributes CERT_EXP[0] = 2^32, so division by zero is
//           unreachable).
//   Step 5: out_i = round_half_up(SOFTMAX_SCALE * numer_i / denom) computed
//           as the exact integer division
//           (2 * SOFTMAX_SCALE * numer_i + denom) / (2 * denom)
//           with SOFTMAX_SCALE = 2^15 — the attention path's quantization
//           scale. out_i is in [0, 2^15], encoded as a canonical field
//           element.
//
// Properties an auditor can check by hand: uniform row -> round(2^15/n) each
// entry; the max entry -> the largest output; a row spread wider than ~22
// under the max zeroes the tail (the float law does the same at this scale);
// the whole law is EXACT integer arithmetic — client and node re-derive the
// same bytes bit-for-bit, which is what makes the softmax hop a chain
// commitment rather than a client promise. The relation to the float64
// reference (numpy softmax * 2^15 rounded) is |certified - float64| <= 1 per
// element — asserted by the experiment, disclosed in the receipt.
// ── P18 (DEF-435, CA-R409): THE AXIS LAW + the PER-SAMPLE LayerNorm ───────
// THE FINDING (owned at P18; not caught by the external audits): every
// committed op above acts on the ROWS of the verified result. In the claim
// convention C = A*B with A = the model weights (features x inputs, the
// model-bound side) and B = the data (inputs x samples, the dataset side),
// the verified result is (features x samples) — so a ROW is ONE FEATURE
// ACROSS THE WHOLE BATCH. The P15/P17 row-wise "layernorm" therefore
// normalizes each feature over the batch statistics (a batch-normalization
// shape), NOT each sample's feature vector. It is a well-defined exact op
// and its commitments/receipts stay valid — but it is NOT the LayerNorm of a
// model, and a model inference chain must not be built on it.
// THE AXIS LAW (CA-R409): every committed op STATES its axis. Row-wise ops
// (identity/relu/transpose/softmax/layernorm) act on rows = features in the
// model convention; softmax over a row is the attention law's per-query
// softmax ONLY when rows are queries (scores = Q*K^T) — the caller must
// state which object a row is. The per-SAMPLE LayerNorm below acts on
// COLUMNS (each column = one sample's feature vector in the model
// convention) and is the conventional model LayerNorm.
//
// THE PER-SAMPLE LAW (DEF-435), stated before implementation (Q7):
//   Input : the verified result C (n x n canonical field elements).
//   For each COLUMN j: s = (C[0][j], ..., C[n-1][j]) — sample j's features.
//   Stage 1 (affine-free, "layernorm_sample"): apply the DEF-433 v2/DEF-434
//           integer law to s exactly as written above (same mu, delta, SS,
//           den, R, out formula, same certified domain |s_i| < 2^32, same
//           all-zero DEGENERATE marker for an out-of-domain column).
//   Stage 2 (affine, "layernorm_sample_affine"): gamma and beta are the
//           PARENT CLAIM'S MODEL parameters (they ride the model commitment:
//           /register_model with optional "gamma"/"beta" binds them into a
//           versioned model_cid). Certified parameter domain:
//           |gamma_i| <= 2^18 (gamma_i = 2^15 * gamma), |beta_i| < 2^26
//           (beta_i = 2^15 * beta) — both read as signed canonical integers.
//           With y_i the Stage-1 signed output (scale 2^15):
//             x_i = floor((2 * y_i * gamma_i + 2^15) / 2^16) + beta_i
//           — round-half-up of y_i*gamma_i/2^15 with TRUE floor, plus beta.
//           A DEGENERATE column emits zeros and the affine stage is SKIPPED
//           for it (the marker stays all-zero; it never becomes beta).
//   Bounds: |y_i| <= 2^15*sqrt(n) <= 2^23 (n <= 256); |y_i*gamma_i| < 2^41;
//           |x_i| < 2^41 + 2^26 < 2^42 — every product fits __int128 with the
//           signed encoding exact (no modular wrap).
//   Commitment domains: HSMA/POUW/CHAIN-LAYERNORM-SAMPLE/v1 and
//           HSMA/POUW/CHAIN-LAYERNORM-SAMPLE-AFFINE/v1 (op-bound, axis-bound).
//   Settlement: the node commits Stage 1 for every credit-settling parent;
//           it commits Stage 2 IFF the parent's registered model carries
//           gamma/beta — a child declaring the affine op against a parent
//           whose model is affine-free is refused as AFFINE_UNBOUND (named).
//   Identity note: the parent's content identity covers (n, a, b) only; the
//           affine digest is taken from the model the parent was BOUND to at
//           its first settlement (first-write-wins), stated.
// P19 (DEF-438): the TRANSFORMER op set — laws in transformerops.hpp.
// RMSNorm is affine-only (its parameters ride the model commitment like
// DEF-435's; a gamma-only model registers beta = 0).
enum class ChainOp : std::uint8_t {
    IDENTITY = 0, RELU = 1, TRANSPOSE = 2, SOFTMAX = 3, LAYERNORM = 4,
    LAYERNORM_SAMPLE = 5, LAYERNORM_SAMPLE_AFFINE = 6,
    GELU_TANH = 7, RMSNORM_AFFINE = 8, RMSNORM_SAMPLE_AFFINE = 9,
    ROPE = 10, ROPE_TRANSPOSE = 11, ATTN_SOFTMAX = 12
};

inline const char* chain_op_name(ChainOp op) noexcept {
    switch (op) {
        case ChainOp::RELU:                      return "relu";
        case ChainOp::TRANSPOSE:                 return "transpose";
        case ChainOp::SOFTMAX:                   return "softmax";
        case ChainOp::LAYERNORM:                 return "layernorm";
        case ChainOp::LAYERNORM_SAMPLE:          return "layernorm_sample";
        case ChainOp::LAYERNORM_SAMPLE_AFFINE:   return "layernorm_sample_affine";
        case ChainOp::GELU_TANH:                return "gelu_tanh";
        case ChainOp::RMSNORM_AFFINE:           return "rmsnorm_affine";
        case ChainOp::RMSNORM_SAMPLE_AFFINE:    return "rmsnorm_sample_affine";
        case ChainOp::ROPE:                     return "rope";
        case ChainOp::ROPE_TRANSPOSE:           return "rope_transpose";
        case ChainOp::ATTN_SOFTMAX:               return "attn_softmax";
        default:                                 return "identity";
    }
}

inline bool chain_op_from_name(const char* s, std::size_t len, ChainOp& out) noexcept {
    if (!s) return false;
    if (len == 8 && std::memcmp(s, "identity", 8) == 0) { out = ChainOp::IDENTITY; return true; }
    if (len == 4 && std::memcmp(s, "relu", 4) == 0)     { out = ChainOp::RELU;      return true; }
    if (len == 9 && std::memcmp(s, "transpose", 9) == 0){ out = ChainOp::TRANSPOSE; return true; }
    if (len == 7 && std::memcmp(s, "softmax", 7) == 0)  { out = ChainOp::SOFTMAX;   return true; }
    if (len == 9 && std::memcmp(s, "layernorm", 9) == 0){ out = ChainOp::LAYERNORM; return true; }
    // longest names first: "layernorm_sample_affine" contains "layernorm_sample"
    // (lengths via sizeof so a miscount is a compile-time impossibility)
    if (len == sizeof("layernorm_sample_affine") - 1
        && std::memcmp(s, "layernorm_sample_affine", sizeof("layernorm_sample_affine") - 1) == 0) {
        out = ChainOp::LAYERNORM_SAMPLE_AFFINE; return true;
    }
    if (len == sizeof("layernorm_sample") - 1
        && std::memcmp(s, "layernorm_sample", sizeof("layernorm_sample") - 1) == 0) {
        out = ChainOp::LAYERNORM_SAMPLE; return true;
    }
#define HSMA_OP_NAME(name_, op_) \
    if (len == sizeof(name_) - 1 && std::memcmp(s, name_, sizeof(name_) - 1) == 0) { out = op_; return true; }
    HSMA_OP_NAME("gelu_tanh", ChainOp::GELU_TANH)
    HSMA_OP_NAME("rmsnorm_affine", ChainOp::RMSNORM_AFFINE)
    HSMA_OP_NAME("rmsnorm_sample_affine", ChainOp::RMSNORM_SAMPLE_AFFINE)
    HSMA_OP_NAME("rope", ChainOp::ROPE)
    HSMA_OP_NAME("rope_transpose", ChainOp::ROPE_TRANSPOSE)
    HSMA_OP_NAME("attn_softmax", ChainOp::ATTN_SOFTMAX)
#undef HSMA_OP_NAME
    return false;
}

// ── P15 (DEF-433, CORRECTED AT DEF-434): the CERTIFIED LAYERNORM op — the
// fifth committed derivation, added per Q7's law-first rule. THE LAW, v2 —
// the CONVENTIONAL LayerNorm semantics. THE CORRECTION (the external audit's
// mathematical finding): the v1 normalizer was sqrt(SS + n) — missing the
// per-row division, which made the op a custom row normalization rather
// than LayerNorm; v2 restores the standard algebra
//
//      y_i = delta_i / sqrt(SS/n + epsilon) = delta_i * sqrt(n) / sqrt(SS + n)
//
//   with epsilon = 1 per element (the stated variance floor) and bumps the
//   commitment domain to HSMA/POUW/CHAIN-LAYERNORM/v2 — a v1 commitment can
//   never match a v2 derivation, so the two laws cannot be confused.
//
//   FLOAT-FREE (DEC-090), exact integer:
//   Input : one ROW of n canonical field elements, the signed half-point
//           interpretation (the same house law as relu/softmax).
//   Domain: CERTIFIED |s_i| < 2^32 (the model band); a row outside it is
//           DEGENERATE — every output 0 (stated, like softmax's d > 64).
//   Step 1: T = sum_i s_i.
//   Step 2: mu = floor((2*T + n) / (2*n)) — the mean rounded HALF-UP with
//           TRUE floor for negatives (C++ '/' truncates toward zero; the
//           fixture [-1,-5,-1,-9] pins mu = -4, not -3).
//   Step 3: delta_i = s_i - mu.
//   Step 4: SS = sum delta_i^2 ; den = SS + n (the epsilon floor).
//   Step 5: R = isqrt(n * den * 2^32) — the integer Newton floor root at
//           2^32 PRECISION (the scaling kills the small-denominator floor
//           bias; pinned against Python math.isqrt in test_step80).
//   Step 6: out_i = floor((2 * 2^15 * delta_i * n * 2^16 + R) / (2 * R)) —
//           round-half-up with TRUE floor for negative deltas — a SIGNED
//           integer encoded canonically (negative as p - |out|).
//
//   ALGEBRA: 2^15*delta_i*n*2^16 / (sqrt(n*den)*2^16) = 2^15*delta_i*sqrt(n)
//   / sqrt(den) = 2^15 * delta_i / sqrt(den/n) — the CONVENTIONAL form
//   exactly; the only deviations from a float64 reference are the integer
//   mean's rounding and the isqrt floor. MEASURED (the audit's
//   quantification ask; the P18 survey widens it): the deviation is driven
//   by the input MAGNITUDE, not the row width — over the band |s| <= 2^21
//   the max deviation vs the float64 reference at scale 2^15 is <= 1 LSB at
//   EVERY width surveyed (n in {2,3,4,8,16,32,64,128,256}); SMALL-VALUE rows
//   deviate far more because the integer mean's half-unit rounding is
//   material there ([10,0,0,0] deviates ~4010 LSB, [5,5,6,5] ~7517 LSB —
//   disclosed with pinned fixtures, never hidden); the law is exact
//   regardless. The degenerate test is on the INPUTS |s_i| >= 2^32 (an
//   in-domain row may have |delta_i| >= 2^32 and is still computed).
//   THE AFFINE PARAMETERS (gamma/beta): the law is the AFFINE-FREE form;
//   per-model gamma/beta would ride the model commitment — future work,
//   stated.
//   THE WORST-CASE ARITHMETIC BOUNDS (the external audit's formal-bounds
//   ask, stated NEXT to the implementation; the certified domain makes each
//   bound closed-form, and every step below fits __int128 with margin):
//     |s_i|          < 2^32                    (the certified domain)
//     |mu|           <= 2^32                   (a mean of in-domain values)
//     |delta_i|      < 2^33                    (s_i - mu)
//     SS             < n * 2^66  <= 2^74       (n <= 2^8 in the claim band)
//     den = SS + n   < 2^74 + 2^8  < 2^75
//     r_arg          = n * den * 2^32 < 2^8 * 2^75 * 2^32 = 2^115  (i128 OK)
//     R              = isqrt(r_arg) < 2^58
//     |num2|         = |2 * 2^15 * delta_i * n * 2^16| + R < 2^16*2^33*2^8*2^16 + 2^58 = 2^73 + 2^58  (i128 OK)
//     |out_i|        <= 2^15 * |delta_i| * sqrt(n) / sqrt(den)
//                    <= 2^15 * sqrt(n)            <= 2^23 for n <= 2^16
//     encoding       |out_i| < 2^23 << p, so p - |out| and the canonical
//                    conversion are exact (no modular wrap in any case).
//   DEGENERATE ROWS ARE NAMED (the audit's status ask): an out-of-domain row
//   is detected by layernorm_row_degenerate() BEFORE the derivation — a
//   client MUST assert non-degenerate rows; a committed all-zero LN output
//   is the DEGENERATE marker, never an ordinary normalization result.
// DEF-433 v2/DEF-434 (the audit's named-status ask): is this row DEGENERATE
// (outside the certified domain |s| < 2^32)? A degenerate row's LN output is
// the all-zero marker — clients and experiment receipts MUST call this
// BEFORE consuming the derivation: zero output is the degenerate marker,
// never an ordinary normalization result.
inline bool layernorm_row_degenerate(const std::vector<fp::fe>& C, std::size_t row0,
                                     unsigned n) noexcept {
    if (n == 0 || row0 + n > C.size()) return true;   // malformed = degenerate
    constexpr __int128 DOMAIN_MAX = (__int128)1 << 32;
    for (unsigned k = 0; k < n; ++k) {
        __int128 v = 0;
        if (!signed_small(C[row0 + k], v)) return true;   // |s| >= 2^64: degenerate
        if (v >= DOMAIN_MAX || v <= -DOMAIN_MAX) return true;
    }
    return false;
}
// encode a signed integer as a canonical field element (negative as p - |v|)
inline void encode_signed_i128(__int128 v, std::uint8_t* out32) noexcept {
    if (v < 0) {
        const unsigned __int128 mag = (unsigned __int128)(-v);
        std::array<std::uint64_t, 4> ml{
            (std::uint64_t)mag,
            (std::uint64_t)(mag >> 64), 0ull, 0ull};
        std::array<std::uint64_t, 4> enc{};
        limbs_negate(ml, enc);   // enc = p - |v|
        const fp::fe ofe = fp::fe_from_canonical_limbs(enc);
        fp::fe_to_le_bytes(ofe, reinterpret_cast<std::byte*>(out32));
        return;
    }
    const fp::fe ofe = fe_from_canonical_i128(v);
    fp::fe_to_le_bytes(ofe, reinterpret_cast<std::byte*>(out32));
}

// the DEF-433 v2/DEF-434 law's CORE: one row -> n SIGNED integer outputs.
// Returns false when the row is DEGENERATE (out is all-zero then). Both the
// row-wise op and the per-sample op (DEF-435) call THIS — one law.
inline bool layernorm_row_core(const std::vector<fp::fe>& C, std::size_t row0,
                               unsigned n, std::vector<__int128>& out) noexcept {
    out.assign((std::size_t)n, 0);
    if (n == 0 || row0 + n > C.size()) return false;
    constexpr __int128 DOMAIN_MAX = (__int128)1 << 32;
    constexpr __int128 SCALE = (__int128)1 << 15;
    // pass 1: the signed values (certified domain) + the sum
    std::vector<__int128> s((std::size_t)n);
    __int128 tot = 0;
    for (unsigned k = 0; k < n; ++k) {
        __int128 v = 0;
        const bool small = signed_small(C[row0 + k], v);
        if (!small || v >= DOMAIN_MAX || v <= -DOMAIN_MAX) {
            // DEGENERATE (stated): the whole row outputs zero
            return false;
        }
        s[k] = v;
        tot += v;
    }
    // step 2: the mean with TRUE floor (C++ '/' truncates toward zero)
    const __int128 num = 2 * tot + (__int128)n;
    const __int128 mu = (num >= 0) ? (num / ((__int128)n * 2)) : -(((-num) + ((__int128)n * 2 - 1)) / ((__int128)n * 2));
    // steps 3-4: deltas, SS, the epsilon floor
    __int128 ss = 0;
    for (unsigned k = 0; k < n; ++k) ss += (s[k] - mu) * (s[k] - mu);
    const __int128 den = ss + (__int128)n;
    // step 5: R = isqrt(n * den * 2^32) — Newton, floor, at 2^32 precision
    const __int128 r_arg = (__int128)n * den * ((__int128)1 << 32);
    __int128 R = r_arg > 0 ? r_arg : 1;
    while (true) {
        const __int128 nxt = (R + r_arg / R) / 2;
        if (nxt >= R) break;
        R = nxt;
    }
    if (R < 1) R = 1;
    // step 6: out_i = round_half_up(SCALE * delta_i * n * 2^16 / R) with TRUE
    // floor for negative deltas (2^16 rides the numerator so the isqrt's
    // 2^32-precision denominator leaves the result unbiased at LSB scale)
    for (unsigned k = 0; k < n; ++k) {
        const __int128 dlt = s[k] - mu;
        const __int128 num2 = 2 * SCALE * dlt * ((__int128)n * ((__int128)1 << 16)) + R;
        const __int128 den2 = 2 * R;
        out[(std::size_t)k] = (num2 >= 0) ? (num2 / den2) : -(((-num2) + den2 - 1) / den2);
    }
    return true;
}
inline bool layernorm_row_bytes(const std::vector<fp::fe>& C, std::size_t row0,
                                unsigned n, std::uint8_t* out32) noexcept {
    // a MALFORMED row writes NOTHING (the P15 contract: the caller's buffer
    // law is untouched) — only a well-formed row is encoded
    if (n == 0 || row0 + n > C.size()) return false;
    std::vector<__int128> outs;
    const bool ok = layernorm_row_core(C, row0, n, outs);
    for (unsigned k = 0; k < n; ++k)
        encode_signed_i128(ok ? outs[(std::size_t)k] : 0, out32 + (std::size_t)k * 32);
    return true;
}

// ── DEF-435: the PER-SAMPLE LayerNorm over the verified result ────────────
// Column j of C (features x samples) is sample j's feature vector. With
// gamma/beta (both non-null, length n — the parent model's registered
// parameters) the affine stage applies; otherwise the output is Stage 1.
// out receives n*n canonical LE bytes (row-major, the same layout as C).
inline void layernorm_sample_bytes(const std::vector<fp::fe>& C, unsigned n,
                                   const std::int64_t* gamma, const std::int64_t* beta,
                                   std::uint8_t* out32) noexcept {
    if (n == 0 || C.size() < (std::size_t)n * n) return;
    std::vector<fp::fe> col((std::size_t)n);
    std::vector<__int128> outs;
    const bool affine = (gamma != nullptr && beta != nullptr);
    constexpr __int128 HALF_UP = (__int128)1 << 15;
    constexpr __int128 DEN = (__int128)1 << 16;
    for (unsigned j = 0; j < n; ++j) {
        for (unsigned k = 0; k < n; ++k) col[(std::size_t)k] = C[(std::size_t)k * n + j];
        const bool ok = layernorm_row_core(col, 0, n, outs);
        for (unsigned k = 0; k < n; ++k) {
        std::uint8_t* dst = out32 + ((std::size_t)k * n + j) * 32;
            if (!ok) {                       // DEGENERATE column: zeros, affine skipped
                encode_signed_i128(0, dst);
                continue;
            }
            __int128 x = outs[(std::size_t)k];
            if (affine) {
                // x_k = floor((2*y_k*g_k + 2^15) / 2^16) + b_k, TRUE floor
                const __int128 num = 2 * x * (__int128)gamma[(std::size_t)k] + HALF_UP;
                const __int128 q = (num >= 0) ? (num / DEN) : -(((-num) + DEN - 1) / DEN);
                x = q + (__int128)beta[(std::size_t)k];
            }
            encode_signed_i128(x, dst);
        }
    }
}

// P19 (DEF-438): the transformer ops — stated in transformerops.hpp
#include <hsma/transformerops.hpp>

// apply op to the verified result matrix -> canonical LE bytes
inline void apply_op(ChainOp op, const std::vector<fp::fe>& C, unsigned n,
                     std::vector<std::uint8_t>& out) {
    out.assign(C.size() * 32, 0);
    if (op == ChainOp::IDENTITY) {
        for (std::size_t k = 0; k < C.size(); ++k)
            fp::fe_to_le_bytes(C[k], reinterpret_cast<std::byte*>(out.data() + k * 32));
    } else if (op == ChainOp::RELU) {
        for (std::size_t k = 0; k < C.size(); ++k) {
            const fp::fe r = relu_fe(C[k]);
            fp::fe_to_le_bytes(r, reinterpret_cast<std::byte*>(out.data() + k * 32));
        }
    } else if (op == ChainOp::SOFTMAX) {
        // DEF-431: row-wise certified quantized softmax over the VERIFIED
        // matrix. A row whose law cannot re-derive (the degenerate guard)
        // leaves that row ZERO — and the caller's commitment is taken from
        // these bytes either way, so a silent wrong row is impossible (the
        // child edge would mismatch, fail-closed).
        for (unsigned i = 0; i < n; ++i)
            (void)softmax_row_bytes(C, (std::size_t)i * n, n,
                                    out.data() + (std::size_t)i * n * 32);
    } else if (op == ChainOp::LAYERNORM) {
        // DEF-433: row-wise certified LayerNorm over the VERIFIED matrix.
        // Degenerate rows (outside the certified domain) emit ZERO — stated,
        // fail-closed at the child edge either way.
        for (unsigned i = 0; i < n; ++i)
            (void)layernorm_row_bytes(C, (std::size_t)i * n, n,
                                      out.data() + (std::size_t)i * n * 32);
    } else if (op == ChainOp::LAYERNORM_SAMPLE) {
        // DEF-435: per-sample (column-wise) certified LayerNorm, affine-free
        layernorm_sample_bytes(C, n, nullptr, nullptr, out.data());
    } else if (op == ChainOp::GELU_TANH) {
        gelu_tanh_bytes(C, C.size(), out.data());
    } else if (op == ChainOp::RMSNORM_AFFINE) {
        rmsnorm_bytes(C, n, nullptr, nullptr, false, out.data());          // affine-free stage
    } else if (op == ChainOp::RMSNORM_SAMPLE_AFFINE) {
        rmsnorm_bytes(C, n, nullptr, nullptr, true, out.data());           // affine-free stage
    } else if (op == ChainOp::ROPE) {
        rope_bytes(C, n, false, out.data());
    } else if (op == ChainOp::ROPE_TRANSPOSE) {
        rope_bytes(C, n, true, out.data());
    } else if (op == ChainOp::ATTN_SOFTMAX) {
        attn_softmax_bytes(C, n, out.data());
    } else {   // TRANSPOSE: out[i*n + j] = C[j*n + i]
        for (unsigned i = 0; i < n; ++i)
            for (unsigned j = 0; j < n; ++j)
                fp::fe_to_le_bytes(C[(std::size_t)j * n + i],
                    reinterpret_cast<std::byte*>(out.data() + ((std::size_t)i * n + j) * 32));
    }
}

// DEF-435: the affine per-sample op — gamma/beta are the PARENT model's
// registered parameters (length n each; the caller guarantees the domain).
inline void apply_op_affine(ChainOp op, const std::vector<fp::fe>& C, unsigned n,
                            const std::int64_t* gamma, const std::int64_t* beta,
                            std::vector<std::uint8_t>& out) {
    out.assign(C.size() * 32, 0);
    if (op == ChainOp::LAYERNORM_SAMPLE_AFFINE)
        layernorm_sample_bytes(C, n, gamma, beta, out.data());
    else if (op == ChainOp::RMSNORM_AFFINE)
        rmsnorm_bytes(C, n, gamma, beta, false, out.data());
    else if (op == ChainOp::RMSNORM_SAMPLE_AFFINE)
        rmsnorm_bytes(C, n, gamma, beta, true, out.data());
    else
        apply_op(op, C, n, out);   // every other op is parameter-free
}

// (4) the chain commitment: SHA256("HSMA/POUW/CHAIN-<OP>/v1" || le32(n) || op_bytes)
inline usefulwork::ContentId chain_commitment(ChainOp op, unsigned n,
                                              const std::uint8_t* bytes,
                                              std::size_t len) noexcept {
    static const char DOM_ID[]  = "HSMA/POUW/CHAIN-IDENTITY/v1";   // 27 chars
    static const char DOM_RE[]  = "HSMA/POUW/CHAIN-RELU/v1";       // 23 chars
    static const char DOM_TR[]  = "HSMA/POUW/CHAIN-TRANSPOSE/v1";  // 28 chars
    static const char DOM_SM[]  = "HSMA/POUW/CHAIN-SOFTMAX/v1";    // 26 chars (P14, DEF-431)
    static const char DOM_LN[]  = "HSMA/POUW/CHAIN-LAYERNORM/v2";  // 28 chars (P15, DEF-433 v2/DEF-434)
    static const char DOM_LNS[] = "HSMA/POUW/CHAIN-LAYERNORM-SAMPLE/v1";         // 35 chars (P18, DEF-435)
    static const char DOM_LNSA[] = "HSMA/POUW/CHAIN-LAYERNORM-SAMPLE-AFFINE/v1"; // 43 chars (P18, DEF-435)
    static const char DOM_GE[] = "HSMA/POUW/CHAIN-GELU-TANH/v1";                     // P19, DEF-438
    static const char DOM_RN[] = "HSMA/POUW/CHAIN-RMSNORM-AFFINE/v1";
    static const char DOM_RNS[] = "HSMA/POUW/CHAIN-RMSNORM-SAMPLE-AFFINE/v1";
    static const char DOM_RP[] = "HSMA/POUW/CHAIN-ROPE/v1";
    static const char DOM_RPT[] = "HSMA/POUW/CHAIN-ROPE-TRANSPOSE/v1";
    static const char DOM_SE[] = "HSMA/POUW/CHAIN-ATTN-SOFTMAX/v1";
    const char* dom; std::size_t dlen;
    if (op == ChainOp::RELU)                      { dom = DOM_RE;   dlen = sizeof(DOM_RE) - 1; }
    else if (op == ChainOp::TRANSPOSE)            { dom = DOM_TR;   dlen = sizeof(DOM_TR) - 1; }
    else if (op == ChainOp::SOFTMAX)              { dom = DOM_SM;   dlen = sizeof(DOM_SM) - 1; }
    else if (op == ChainOp::LAYERNORM)            { dom = DOM_LN;   dlen = sizeof(DOM_LN) - 1; }
    else if (op == ChainOp::LAYERNORM_SAMPLE)     { dom = DOM_LNS;  dlen = sizeof(DOM_LNS) - 1; }
    else if (op == ChainOp::LAYERNORM_SAMPLE_AFFINE) { dom = DOM_LNSA; dlen = sizeof(DOM_LNSA) - 1; }
    else if (op == ChainOp::GELU_TANH)               { dom = DOM_GE;  dlen = sizeof(DOM_GE) - 1; }
    else if (op == ChainOp::RMSNORM_AFFINE)          { dom = DOM_RN;  dlen = sizeof(DOM_RN) - 1; }
    else if (op == ChainOp::RMSNORM_SAMPLE_AFFINE)   { dom = DOM_RNS; dlen = sizeof(DOM_RNS) - 1; }
    else if (op == ChainOp::ROPE)                    { dom = DOM_RP;  dlen = sizeof(DOM_RP) - 1; }
    else if (op == ChainOp::ROPE_TRANSPOSE)          { dom = DOM_RPT; dlen = sizeof(DOM_RPT) - 1; }
    else if (op == ChainOp::ATTN_SOFTMAX)            { dom = DOM_SE;  dlen = sizeof(DOM_SE) - 1; }
    else                                          { dom = DOM_ID;   dlen = sizeof(DOM_ID) - 1; }
    std::vector<std::uint8_t> cat;
    cat.reserve(dlen + 4 + len);
    cat.insert(cat.end(), dom, dom + dlen);
    cat.push_back((std::uint8_t)(n));
    cat.push_back((std::uint8_t)(n >> 8));
    cat.push_back((std::uint8_t)(n >> 16));
    cat.push_back((std::uint8_t)(n >> 24));
    cat.insert(cat.end(), bytes, bytes + len);
    usefulwork::ContentId out{};
    digest::sha256(cat.data(), cat.size(), out.data());
    return out;
}

// (5) the registry value: the parent's verified result committed under ALL
// FOUR ops at settlement time (the writer site is the settlement — the only
// place the verifier holds the authoritative recomputed C). The softmax
// digest is the P14 addition (DEF-431); a value-initialized (all-zero)
// softmax digest — e.g. a P13-era aggregate init in a test — simply never
// matches a real commitment, fail-closed.
struct ChainCommit {
    usefulwork::ContentId identity{};   // op bytes as-is
    usefulwork::ContentId relu{};       // elementwise signed-relu bytes
    usefulwork::ContentId transpose{};  // row-major transpose bytes
    usefulwork::ContentId softmax{};    // DEF-431: the certified quantized-softmax bytes
    usefulwork::ContentId layernorm{};  // DEF-433: the certified row-wise LayerNorm bytes (P15)
    usefulwork::ContentId layernorm_sample{};         // DEF-435: per-sample affine-free (P18)
    usefulwork::ContentId layernorm_sample_affine{};  // DEF-435: per-sample with the parent model's gamma/beta
    usefulwork::ContentId gelu_tanh{};                // DEF-438: certified tanh-GELU (P19)
    usefulwork::ContentId rmsnorm_affine{};           // DEF-438: row-wise RMSNorm with the parent model's gamma/beta
    usefulwork::ContentId rmsnorm_sample_affine{};    // DEF-438: column-wise RMSNorm with the parent model's gamma/beta
    usefulwork::ContentId rope{};                     // DEF-438: rotary embedding, rows = tokens
    usefulwork::ContentId rope_transpose{};           // DEF-438: transpose(rope(C))
    usefulwork::ContentId attn_softmax{};             // DEF-438: softmax(floor(S/2^32)) + I (the attention residual)
};

// DEF-435: compute EVERY commitment of a verified result at settlement —
// the one function the settlement site calls (and test_step81 pins).
// gamma/beta: the parent claim's registered model parameters (length n
// each) or null when the model is affine-free (then the affine digest stays
// zero — a child declaring the affine op is refused as AFFINE_UNBOUND).
inline ChainCommit chain_commit_all(const std::vector<fp::fe>& C, unsigned n,
                                    const std::int64_t* gamma, const std::int64_t* beta) {
    ChainCommit cc{};
    std::vector<std::uint8_t> opb;
    auto commit = [&](ChainOp op) {
        apply_op(op, C, n, opb);
        return chain_commitment(op, n, opb.data(), opb.size());
    };
    cc.identity = commit(ChainOp::IDENTITY);
    cc.relu = commit(ChainOp::RELU);
    cc.transpose = commit(ChainOp::TRANSPOSE);
    cc.softmax = commit(ChainOp::SOFTMAX);
    cc.layernorm = commit(ChainOp::LAYERNORM);
    cc.layernorm_sample = commit(ChainOp::LAYERNORM_SAMPLE);
    cc.gelu_tanh = commit(ChainOp::GELU_TANH);
    cc.rope = commit(ChainOp::ROPE);
    cc.rope_transpose = commit(ChainOp::ROPE_TRANSPOSE);
    cc.attn_softmax = commit(ChainOp::ATTN_SOFTMAX);
    if (gamma != nullptr && beta != nullptr) {
        apply_op_affine(ChainOp::LAYERNORM_SAMPLE_AFFINE, C, n, gamma, beta, opb);
        cc.layernorm_sample_affine = chain_commitment(ChainOp::LAYERNORM_SAMPLE_AFFINE, n,
                                                      opb.data(), opb.size());
        apply_op_affine(ChainOp::RMSNORM_AFFINE, C, n, gamma, beta, opb);
        cc.rmsnorm_affine = chain_commitment(ChainOp::RMSNORM_AFFINE, n, opb.data(), opb.size());
        apply_op_affine(ChainOp::RMSNORM_SAMPLE_AFFINE, C, n, gamma, beta, opb);
        cc.rmsnorm_sample_affine = chain_commitment(ChainOp::RMSNORM_SAMPLE_AFFINE, n,
                                                    opb.data(), opb.size());
    }
    return cc;
}

// (6) the edge check: does the claim's operand side equal op(parent's
// verified result)? Hash equality — the same discipline as P1/P2 binding.
// Unknown parent -> false (fail-closed, the caller names WHICH edge failed).
//
// P14 (DEF-430): edge_ok keeps its exact P13 signature and law (no expiry);
// the node's admission + settlement use edge_check, which NAMES the failure
// and enforces the optional retention law:
//   OK             the declared derivation re-derives exactly
//   UNKNOWN_PARENT the parent content identity has no committed entry
//   EXPIRED        the parent's entry is older than retention_epochs
//                  (settled_epoch + retention < now_epoch; retention 0 =
//                  the P13 no-expiry law, EXPIRED unreachable)
//   MISMATCH      the parent exists but the declared op bytes do not
//                  re-derive (op confusion or tampered operand)
//   AFFINE_UNBOUND (P18, DEF-435) the child declared the affine per-sample
//                  op but the parent committed NO affine derivation — its
//                  model carries no gamma/beta (the parameters ride the
//                  model commitment; without them there is nothing to bind)
enum class EdgeStatus : std::uint8_t { OK = 0, UNKNOWN_PARENT, EXPIRED, MISMATCH, AFFINE_UNBOUND };

struct ChainRegistryView {
    const std::map<usefulwork::ContentId, ChainCommit>& commits;
    const std::map<usefulwork::ContentId, std::uint64_t>& epochs;  // parent -> settled epoch
    std::uint64_t now_epoch;                                        // explorer::g_chain_epoch
    std::uint64_t retention_epochs;                                 // 0 = no expiry (P13 law)
};

inline EdgeStatus edge_check(const ChainRegistryView& v,
                             const usefulwork::ContentId& parent, ChainOp op, unsigned n,
                             const std::uint8_t* side_bytes, std::size_t side_len) noexcept {
    const auto it = v.commits.find(parent);
    if (it == v.commits.end()) return EdgeStatus::UNKNOWN_PARENT;
    if (v.retention_epochs > 0) {
        const auto e = v.epochs.find(parent);
        const std::uint64_t settled = (e == v.epochs.end()) ? 0ull : e->second;
        // subtraction form: no overflow, EXPIRED iff older than the window
        if (v.now_epoch > settled && v.now_epoch - settled > v.retention_epochs)
            return EdgeStatus::EXPIRED;
    }
    const usefulwork::ContentId got = chain_commitment(op, n, side_bytes, side_len);
    bool ok = false;
    switch (op) {
        case ChainOp::RELU:                      ok = (got == it->second.relu);                     break;
        case ChainOp::TRANSPOSE:                 ok = (got == it->second.transpose);                break;
        case ChainOp::SOFTMAX:                   ok = (got == it->second.softmax);                  break;
        case ChainOp::LAYERNORM:                 ok = (got == it->second.layernorm);                break;
        case ChainOp::LAYERNORM_SAMPLE:          ok = (got == it->second.layernorm_sample);         break;
        case ChainOp::GELU_TANH:                 ok = (got == it->second.gelu_tanh);                break;
        case ChainOp::ROPE:                      ok = (got == it->second.rope);                     break;
        case ChainOp::ROPE_TRANSPOSE:            ok = (got == it->second.rope_transpose);           break;
        case ChainOp::ATTN_SOFTMAX:               ok = (got == it->second.attn_softmax);               break;
        case ChainOp::RMSNORM_AFFINE: {
            const usefulwork::ContentId zero{};
            if (it->second.rmsnorm_affine == zero) return EdgeStatus::AFFINE_UNBOUND;
            ok = (got == it->second.rmsnorm_affine);
            break;
        }
        case ChainOp::RMSNORM_SAMPLE_AFFINE: {
            const usefulwork::ContentId zero{};
            if (it->second.rmsnorm_sample_affine == zero) return EdgeStatus::AFFINE_UNBOUND;
            ok = (got == it->second.rmsnorm_sample_affine);
            break;
        }
        case ChainOp::LAYERNORM_SAMPLE_AFFINE: {
            const usefulwork::ContentId zero{};
            if (it->second.layernorm_sample_affine == zero) return EdgeStatus::AFFINE_UNBOUND;
            ok = (got == it->second.layernorm_sample_affine);
            break;
        }
        default:                                 ok = (got == it->second.identity);                break;
    }
    return ok ? EdgeStatus::OK : EdgeStatus::MISMATCH;
}

inline const char* edge_status_name(EdgeStatus s) noexcept {
    switch (s) {
        case EdgeStatus::UNKNOWN_PARENT: return "UNKNOWN_PARENT";
        case EdgeStatus::EXPIRED:        return "EXPIRED";
        case EdgeStatus::MISMATCH:       return "MISMATCH";
        case EdgeStatus::AFFINE_UNBOUND: return "AFFINE_UNBOUND";
        default:                         return "OK";
    }
}

// the P13 signature, unchanged law (no expiry): delegates to edge_check
// with an empty epoch map and retention 0.
inline bool edge_ok(const std::map<usefulwork::ContentId, ChainCommit>& reg,
                    const usefulwork::ContentId& parent, ChainOp op, unsigned n,
                    const std::uint8_t* side_bytes, std::size_t side_len) noexcept {
    static const std::map<usefulwork::ContentId, std::uint64_t> no_epochs{};
    const ChainRegistryView v{reg, no_epochs, 0ull, 0ull};
    return edge_check(v, parent, op, n, side_bytes, side_len) == EdgeStatus::OK;
}

// ── (7) P14 (DEF-430): the registry-bounds decisions ─────────────────────
// PURE functions (pinned in test_step77) so the bounds law is testable
// without a node tick.
//
// eligibility: a settled claim becomes a chain parent IFF it settled credit.
// A 0-credit event never grows the registry (the junk-parent inflation kill);
// a duplicate loses nothing (same content identity -> its parent entry
// already exists, first-write-wins); its math stays verifiable by
// resubmission under honest paperwork.
inline bool chain_parent_eligible(std::uint64_t settled_macs) noexcept {
    return settled_macs > 0;
}

// admission: cap (registry size bound) then per-epoch quota (inflation
// bound). refusal reasons are LOUD names the node logs and /verifier counts.
struct ChainAdmission { bool write; const char* refuse_reason; };   // reason nullptr when write
inline ChainAdmission chain_admission(std::size_t registry_size, std::uint64_t cap,
                                      std::uint64_t admitted_epoch,
                                      std::uint64_t quota_epoch) noexcept {
    if (cap != 0 && registry_size >= (std::size_t)cap)
        return {false, "CHAIN_CAP_REACHED"};
    if (quota_epoch != 0 && admitted_epoch >= quota_epoch)
        return {false, "CHAIN_QUOTA_REACHED"};
    return {true, nullptr};
}

// (7) DEF-429: the zero-row law. The canonical field 'a' is n*n elements
// (32B each, row-major); rows [m, n) must be EXACTLY zero bytes. A cheater
// declaring a small m over a full matrix fails here (400 at the door; the
// settlement site RE-DERIVES it from the verifier-held bytes).
inline bool zero_rows_ok(const std::uint8_t* a_le, std::size_t a_len,
                         unsigned n, unsigned m) noexcept {
    if (m == 0 || m > n) return false;
    if (a_len != (std::size_t)n * n * 32) return false;
    for (std::size_t i = (std::size_t)m * n * 32; i < a_len; ++i)
        if (a_le[i] != 0) return false;
    return true;
}

// the SEMANTIC credit: the honest MAC count of a rows_m-declared claim.
inline std::uint64_t semantic_macs(unsigned m, unsigned n) noexcept {
    return (std::uint64_t)m * n * n;
}

} // namespace hsma::usefulchain
