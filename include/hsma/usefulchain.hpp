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
//    a NONLINEAR op that is not one of the three committed derivations
//    (softmax, LayerNorm) has no node-side re-derivation here — a child claim
//    whose input crossed such an op is honestly client-pinned (the attention
//    receipt names the softmax hop), the certified-table path stays future
//    work. Registration of DERIVED models/datasets stays Sybil-open (P1.5).
//
// Float-free, allocation-light, pure digest::sha256 — every commitment has a
// one-line pure-Python mirror (test_step76 pins hardcoded cross-language
// fixtures for all three ops + the relu signed-interpretation edges).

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

// (3) the derivation ops. op(C) -> canonical LE bytes (n*n elements, 32B each).
// C is the VERIFIED result matrix (row-major, Montgomery domain).
enum class ChainOp : std::uint8_t { IDENTITY = 0, RELU = 1, TRANSPOSE = 2 };

inline const char* chain_op_name(ChainOp op) noexcept {
    switch (op) {
        case ChainOp::RELU:      return "relu";
        case ChainOp::TRANSPOSE: return "transpose";
        default:                 return "identity";
    }
}

inline bool chain_op_from_name(const char* s, std::size_t len, ChainOp& out) noexcept {
    if (!s) return false;
    if (len == 8 && std::memcmp(s, "identity", 8) == 0) { out = ChainOp::IDENTITY; return true; }
    if (len == 4 && std::memcmp(s, "relu", 4) == 0)     { out = ChainOp::RELU;      return true; }
    if (len == 9 && std::memcmp(s, "transpose", 9) == 0){ out = ChainOp::TRANSPOSE; return true; }
    return false;
}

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
    } else {   // TRANSPOSE: out[i*n + j] = C[j*n + i]
        for (unsigned i = 0; i < n; ++i)
            for (unsigned j = 0; j < n; ++j)
                fp::fe_to_le_bytes(C[(std::size_t)j * n + i],
                    reinterpret_cast<std::byte*>(out.data() + ((std::size_t)i * n + j) * 32));
    }
}

// (4) the chain commitment: SHA256("HSMA/POUW/CHAIN-<OP>/v1" || le32(n) || op_bytes)
inline usefulwork::ContentId chain_commitment(ChainOp op, unsigned n,
                                              const std::uint8_t* bytes,
                                              std::size_t len) noexcept {
    static const char DOM_ID[]  = "HSMA/POUW/CHAIN-IDENTITY/v1";   // 27 chars
    static const char DOM_RE[]  = "HSMA/POUW/CHAIN-RELU/v1";       // 23 chars
    static const char DOM_TR[]  = "HSMA/POUW/CHAIN-TRANSPOSE/v1";  // 28 chars
    const char* dom; std::size_t dlen;
    if (op == ChainOp::RELU)           { dom = DOM_RE; dlen = sizeof(DOM_RE) - 1; }
    else if (op == ChainOp::TRANSPOSE) { dom = DOM_TR; dlen = sizeof(DOM_TR) - 1; }
    else                               { dom = DOM_ID; dlen = sizeof(DOM_ID) - 1; }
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
// three ops at settlement time (the writer site is the settlement — the only
// place the verifier holds the authoritative recomputed C).
struct ChainCommit {
    usefulwork::ContentId identity{};   // op bytes as-is
    usefulwork::ContentId relu{};       // elementwise signed-relu bytes
    usefulwork::ContentId transpose{};  // row-major transpose bytes
};

// (6) the edge check: does the claim's operand side equal op(parent's
// verified result)? Hash equality — the same discipline as P1/P2 binding.
// Unknown parent -> false (fail-closed, the caller names WHICH edge failed).
inline bool edge_ok(const std::map<usefulwork::ContentId, ChainCommit>& reg,
                    const usefulwork::ContentId& parent, ChainOp op, unsigned n,
                    const std::uint8_t* side_bytes, std::size_t side_len) noexcept {
    const auto it = reg.find(parent);
    if (it == reg.end()) return false;
    const usefulwork::ContentId got = chain_commitment(op, n, side_bytes, side_len);
    switch (op) {
        case ChainOp::RELU:      return got == it->second.relu;
        case ChainOp::TRANSPOSE: return got == it->second.transpose;
        default:                 return got == it->second.identity;
    }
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
