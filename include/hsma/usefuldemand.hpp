#pragma once
// HSMA :: usefuldemand.hpp - DEF-427: the P1/P2 DEMAND LAW.
//
// The Dec-2026 audit's post-DEF-426 review measured (via
// examples/pouw_experiment/trivial_mutation_probe.py) that 9 single-element
// mutations earned 90% of an epoch's settled credit: unique computation !=
// useful AI computation. docs/ECONOMIC_USEFULNESS_DESIGN.md owns the staged
// fix (P0 supply-side-only -> P1 registered-model binding -> P2 dataset
// provenance -> P3 authenticated demand). THIS header implements P1+P2 at
// the work layer, per the audit's instruction to "implement P1 and P2
// carefully, defining exactly what a registered model and dataset commitment
// prove, and what they do not prove".
//
// SCOPE DISCIPLINE (the audit's reviewer requirement): nothing here touches
// the claim-decree payload, the epoch-header commitments, or the agreement
// gates — those are the 5.1-5.4 fleet phases that need independent protocol
// review first. This layer is: identities + registries + hash-equality
// admission checks + the settlement classification. The cryptographic core
// (proof system, accumulator, threshold committee) is untouched.
//
// THE LAW (strict demand policy):
//   a verified claim settles its measured n^3 MACs ONLY IF
//     (1) its field 'a' is byte-identical to a REGISTERED MODEL's weights
//         (P1: model binding), AND
//     (2) its field 'b' is byte-identical to the committed batch at the
//         declared index of a REGISTERED DATASET (P2: provenance).
//   Everything else settles 0 with the reason NAMED in the log — never
//   silently. The policy is a LOUD node flag (--demand-policy strict|open,
//   default open = the DEF-426 composed law unchanged) so the staged rollout
//   is observable and reversible; receipts record which policy ran.
//
// WHAT THE COMMITMENTS PROVE (and do not — mirrors design doc §3/§4):
//   A registered model commitment PROVES: the claim's field 'a' is
//   byte-identical to weights someone registered under that identity.
//   It does NOT prove: the model is a real/trustworthy AI model (registration
//   is Sybil-open until identity/bond lands — the P1.5 step), that the weights
//   are a trained layer of anything, or that anyone demanded the computation.
//   A dataset commitment PROVES: the claim's field 'b' equals the committed
//   batch at the stated index. It does NOT prove: the dataset is valuable
//   demand (a Sybil can register a garbage dataset — P3's problem), that the
//   batch was requested by anyone, or that the registrar is accountable.
//   What the PAIR kills TODAY (measured): exact duplicates (v1 law), the
//   one-element-mutation farming shape (no provenance -> 0), arbitrary random
//   GEMM (no model -> 0), and provenance-forgery attempts (hash mismatch ->
//   400 at the door, no work id consumed).
//
// Float-free, allocation-light, pure digest::sha256 — every identity has a
// one-line pure-Python mirror (test_step75 pins hardcoded cross-language
// fixtures for all four).

#include <hsma/usefulwork.hpp>
#include <hsma/usefulchain.hpp>   // P13 (DEF-428/429): the chain + shape laws
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <map>
#include <vector>

namespace hsma::usefuldemand {

// (1) P1 — the model identity (content-addressed; the weights ARE the identity):
//   model_cid = SHA256("HSMA/POUW/MODEL/v1" || le32(n) || a_bytes)
// n binds the layer shape; a_bytes is the canonical LE field encoding exactly
// as submitted (the bytes field "a" carries). Python mirror:
//   sha256(b"HSMA/POUW/MODEL/v1" + n.to_bytes(4,"little") + a_raw).hexdigest()
inline usefulwork::ContentId model_identity(unsigned n,
                                            const std::uint8_t* a,
                                            std::size_t a_len) noexcept {
    static const char DOMAIN[] = "HSMA/POUW/MODEL/v1";   // 20 bytes + NUL
    std::uint8_t hdr[sizeof(DOMAIN) - 1 + 4];
    std::memcpy(hdr, DOMAIN, sizeof(DOMAIN) - 1);
    hdr[sizeof(DOMAIN) - 1 + 0] = (std::uint8_t)(n);
    hdr[sizeof(DOMAIN) - 1 + 1] = (std::uint8_t)(n >> 8);
    hdr[sizeof(DOMAIN) - 1 + 2] = (std::uint8_t)(n >> 16);
    hdr[sizeof(DOMAIN) - 1 + 3] = (std::uint8_t)(n >> 24);
    // one buffer, one shot — exactly the content law's shape
    std::vector<std::uint8_t> cat;
    cat.reserve(sizeof(hdr) + a_len);
    cat.insert(cat.end(), hdr, hdr + sizeof(hdr));
    cat.insert(cat.end(), a, a + a_len);
    usefulwork::ContentId out{};
    digest::sha256(cat.data(), cat.size(), out.data());
    return out;
}

// (1b) P18 (DEF-435): the model identity WITH affine LayerNorm parameters.
// A model registered with optional "gamma"/"beta" (n canonical signed field
// elements each) is bound under a VERSIONED domain so an affine model can
// never share a cid with the affine-free model of the same weights:
//   model_cid_v2 = SHA256("HSMA/POUW/MODEL/v2" || le32(n) || a_bytes
//                         || gamma_bytes || beta_bytes)
// Python mirror:
//   sha256(b"HSMA/POUW/MODEL/v2" + n.to_bytes(4,"little") + a_raw
//          + gamma_raw + beta_raw).hexdigest()
// Certified parameter domain (checked at registration, loud 400 outside):
//   |gamma_i| <= 2^18, |beta_i| < 2^26 (signed half-point reading).
inline usefulwork::ContentId model_identity_v2(unsigned n,
                                               const std::uint8_t* a, std::size_t a_len,
                                               const std::uint8_t* gamma, std::size_t g_len,
                                               const std::uint8_t* beta, std::size_t b_len) noexcept {
    static const char DOMAIN[] = "HSMA/POUW/MODEL/v2";   // 20 bytes + NUL
    std::vector<std::uint8_t> cat;
    cat.reserve(sizeof(DOMAIN) - 1 + 4 + a_len + g_len + b_len);
    cat.insert(cat.end(), DOMAIN, DOMAIN + sizeof(DOMAIN) - 1);
    cat.push_back((std::uint8_t)(n));
    cat.push_back((std::uint8_t)(n >> 8));
    cat.push_back((std::uint8_t)(n >> 16));
    cat.push_back((std::uint8_t)(n >> 24));
    cat.insert(cat.end(), a, a + a_len);
    cat.insert(cat.end(), gamma, gamma + g_len);
    cat.insert(cat.end(), beta, beta + b_len);
    usefulwork::ContentId out{};
    digest::sha256(cat.data(), cat.size(), out.data());
    return out;
}

// (2) P2 — the batch commitment (one claim's worth of input bytes):
//   batch_cid = SHA256("HSMA/POUW/BATCH/v1" || b_bytes)
inline usefulwork::ContentId batch_commitment(const std::uint8_t* b,
                                              std::size_t b_len) noexcept {
    static const char DOMAIN[] = "HSMA/POUW/BATCH/v1";   // 21 bytes + NUL
    std::vector<std::uint8_t> cat;
    cat.reserve(sizeof(DOMAIN) - 1 + b_len);
    cat.insert(cat.end(), DOMAIN, DOMAIN + sizeof(DOMAIN) - 1);
    cat.insert(cat.end(), b, b + b_len);
    usefulwork::ContentId out{};
    digest::sha256(cat.data(), cat.size(), out.data());
    return out;
}

// (3) P2 — the dataset identity:
//   dataset_cid = SHA256("HSMA/POUW/DATASET/v1" || le32(n) || le64(count) ||
//                        concat(batch_cid[i]))
// REGISTRATION LAW: count >= 1 and every batch_cid DISTINCT — duplicate
// batches would let the same input bytes buy fresh provenance at multiple
// indices (the index-replay hole); the registration rejects them (400).
inline bool dataset_law_ok(const std::vector<usefulwork::ContentId>& batches) noexcept {
    if (batches.empty()) return false;
    for (std::size_t i = 0; i < batches.size(); ++i)
        for (std::size_t k = i + 1; k < batches.size(); ++k)
            if (batches[i] == batches[k]) return false;
    return true;
}

inline usefulwork::ContentId dataset_identity(unsigned n,
                                              const std::vector<usefulwork::ContentId>& batches) noexcept {
    static const char DOMAIN[] = "HSMA/POUW/DATASET/v1";   // 23 bytes + NUL
    std::vector<std::uint8_t> cat;
    cat.reserve(sizeof(DOMAIN) - 1 + 4 + 8 + 32 * batches.size());
    cat.insert(cat.end(), DOMAIN, DOMAIN + sizeof(DOMAIN) - 1);
    cat.push_back((std::uint8_t)(n));
    cat.push_back((std::uint8_t)(n >> 8));
    cat.push_back((std::uint8_t)(n >> 16));
    cat.push_back((std::uint8_t)(n >> 24));
    const std::uint64_t count = batches.size();
    for (int i = 0; i < 8; ++i) cat.push_back((std::uint8_t)(count >> (8 * i)));
    for (const auto& b : batches) cat.insert(cat.end(), b.begin(), b.end());
    usefulwork::ContentId out{};
    digest::sha256(cat.data(), cat.size(), out.data());
    return out;
}

// (4) the model-bound content identity (the design doc's v2 formula):
//   cid_v2 = SHA256("HSMA/POUW/WORK-CONTENT/v2" || le32(n) || ic || model_cid)
// dataset_cid is DELIBERATELY EXCLUDED: the dataset is the provenance
// EVIDENCE, not the identity — the same (n, A, B, model) bytes are ONE
// computation no matter which dataset claims them, so re-provenancing
// identical bytes under another dataset cannot mint a fresh identity
// (the identity-replay hole that a dataset-bearing cid would open).
inline usefulwork::ContentId content_identity_v2(
        unsigned n,
        const std::array<std::uint8_t, 32>& ic,
        const usefulwork::ContentId& model_cid) noexcept {
    static const char DOMAIN[] = "HSMA/POUW/WORK-CONTENT/v2";   // 25 bytes + NUL
    std::uint8_t buf[sizeof(DOMAIN) - 1 + 4 + 32 + 32];
    std::memcpy(buf, DOMAIN, sizeof(DOMAIN) - 1);
    const std::size_t off = sizeof(DOMAIN) - 1;
    buf[off + 0] = (std::uint8_t)(n);
    buf[off + 1] = (std::uint8_t)(n >> 8);
    buf[off + 2] = (std::uint8_t)(n >> 16);
    buf[off + 3] = (std::uint8_t)(n >> 24);
    std::memcpy(buf + off + 4, ic.data(), 32);
    std::memcpy(buf + off + 36, model_cid.data(), 32);
    usefulwork::ContentId out{};
    digest::sha256(buf, sizeof(buf), out.data());
    return out;
}

// (5) registry value types (the maps live in explorer.hpp next to the work
// state, exactly like g_content_settled; process-persistent by the same
// discipline — reset_epoch_ceremony must NOT touch them).
struct RegisteredModel {
    unsigned n = 0;
    std::array<std::uint8_t, 32> weights_sha256{};   // SHA256(a_bytes)
    // P18 (DEF-435): the model's LayerNorm affine parameters, bound into the
    // v2 model_cid. Empty = an affine-free model (the v1 law, unchanged).
    std::vector<std::int64_t> gamma;   // gamma_i = 2^15 * gamma, |gamma_i| <= 2^18
    std::vector<std::int64_t> beta;    // beta_i  = 2^15 * beta,  |beta_i|  <  2^26
    bool has_affine(unsigned nn) const noexcept {
        return gamma.size() == (std::size_t)nn && beta.size() == (std::size_t)nn;
    }
};
// the certified affine parameter domain (DEF-435) — loud 400 at registration
constexpr std::int64_t AFFINE_GAMMA_MAX = 1ll << 18;
constexpr std::int64_t AFFINE_BETA_MAX  = 1ll << 26;
inline bool affine_domain_ok(std::int64_t g, std::int64_t b) noexcept {
    return g >= -AFFINE_GAMMA_MAX && g <= AFFINE_GAMMA_MAX
        && b > -AFFINE_BETA_MAX && b < AFFINE_BETA_MAX;
}
// parse n canonical LE field elements under the signed half-point reading
// into signed integers. False on a wrong length, any non-canonical element
// (DEC-105), or any value outside |v| < 2^62 (the caller names the 400);
// the per-parameter domain (gamma/beta) is checked by the caller.
inline bool parse_signed_params(const std::vector<std::uint8_t>& raw, unsigned n,
                                std::vector<std::int64_t>& out) noexcept {
    out.clear();
    if (raw.size() != (std::size_t)n * 32u) return false;
    out.reserve(n);
    for (unsigned k = 0; k < n; ++k) {
        const auto fb = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(raw.data() + (std::size_t)k * 32));
        if (!fb.ok) { out.clear(); return false; }
        __int128 v = 0;
        if (!usefulchain::signed_small(fb.value, v)
            || v >= ((__int128)1 << 62) || v <= -((__int128)1 << 62)) { out.clear(); return false; }
        out.push_back((std::int64_t)v);
    }
    return true;
}
struct RegisteredDataset {
    unsigned n = 0;
    std::vector<usefulwork::ContentId> batches;      // batch_cid per index
};

// (6) the admission checks — hash equality over the CANONICAL LE bytes the
// claim actually carries (the caller serializes the verifier-held operands
// the same way bind_inputs canonicalized them at ingestion).
inline bool model_binding_ok(const std::map<usefulwork::ContentId, RegisteredModel>& reg,
                             const usefulwork::ContentId& model_cid,
                             unsigned n, const std::uint8_t* a, std::size_t a_len) noexcept {
    const auto it = reg.find(model_cid);
    if (it == reg.end()) return false;
    if (it->second.n != n) return false;
    std::array<std::uint8_t, 32> ahash{};
    digest::sha256(a, a_len, ahash.data());
    return ahash == it->second.weights_sha256;
}

inline bool provenance_ok(const std::map<usefulwork::ContentId, RegisteredDataset>& reg,
                          const usefulwork::ContentId& dataset_cid,
                          std::uint64_t batch_index,
                          const std::uint8_t* b, std::size_t b_len) noexcept {
    const auto it = reg.find(dataset_cid);
    if (it == reg.end()) return false;
    if (batch_index >= it->second.batches.size()) return false;
    usefulwork::ContentId got = batch_commitment(b, b_len);
    return got == it->second.batches[batch_index];
}

// (7) the demand classification (derived at ingestion; the settlement site
// RE-DERIVES it from the verifier-held bytes and the registries — the
// submission's paperwork is never trusted on its own).
enum class DemandClass : std::uint8_t { UNBOUND = 0, MODEL_BOUND = 1, PROVENANCED = 2 };

inline const char* demand_class_name(DemandClass c) noexcept {
    switch (c) {
        case DemandClass::PROVENANCED: return "provenanced";
        case DemandClass::MODEL_BOUND: return "model_bound";
        default:                       return "unbound";
    }
}

// (8) the STRICT settlement law (DEF-427). Returns the settled amount and
// the reason (0 macs = nothing settled; the reason is logged by the caller,
// never silently). Check order is the law's priority: proof, band, the
// usefulness pair (the NEW economics facts), then the dedup laws, then the
// shape law.
enum class SettleReason : std::uint8_t {
    SETTLED = 0, FAILED_PROOF, OUT_OF_BAND,
    USEFULNESS_UNBOUND, USEFULNESS_UNPROVENANCED,
    DUPLICATE_CONTENT_V2, REPLAYED_WORK_ID, SHAPE_REFUSED,
    DUPLICATE_CONTENT,       // P20 (DEF-444): the model-INDEPENDENT (v1) content identity already settled
    CHAIN_BROKEN   // DEF-428: a DECLARED chain edge did not re-derive from
                   // the node's verified-artifact commitments (P13)
};

inline const char* settle_reason_name(SettleReason r) noexcept {
    switch (r) {
        case SettleReason::SETTLED:                 return "SETTLED (provenanced)";
        case SettleReason::FAILED_PROOF:            return "FAILED_PROOF";
        case SettleReason::OUT_OF_BAND:             return "OUT_OF_BAND";
        case SettleReason::USEFULNESS_UNBOUND:      return "USEFULNESS_UNBOUND (strict P1: field 'a' is not a registered model)";
        case SettleReason::USEFULNESS_UNPROVENANCED:return "USEFULNESS_UNPROVENANCED (strict P2: field 'b' has no dataset provenance)";
        case SettleReason::DUPLICATE_CONTENT_V2:    return "DUPLICATE_CONTENT_V2";
        case SettleReason::DUPLICATE_CONTENT:   return "DUPLICATE_CONTENT";
        case SettleReason::REPLAYED_WORK_ID:        return "REPLAYED_WORK_ID";
        case SettleReason::CHAIN_BROKEN:            return "CHAIN_BROKEN (DEF-428: a declared chain edge did not re-derive from the verified artifact)";
        default:                                    return "SHAPE_REFUSED";
    }
}

struct SettleOutcome {
    std::uint64_t macs = 0;
    SettleReason reason = SettleReason::FAILED_PROOF;
};

// P13 (DEF-428/429): the EXTRA settlement facts, RE-DERIVED at the settlement
// site from the verifier-held bytes (the admission paperwork is never trusted
// on its own) — chain edges against the verified-artifact commitment registry
// and the rows_m zero-row declaration. Default = absent (the P11 law bit-for-
// bit unchanged for every existing caller).
struct SettleExtras {
    bool chain_declared = false;   // any chain edge declared
    bool chain_ok = false;         // ALL declared edges re-derived
    bool rows_declared = false;    // rows_m present
    bool rows_ok = false;          // zero-row law holds (re-derived)
    unsigned rows_m = 0;           // the declared semantic row count
};

// P20 (DEF-444): register_state=false COMPUTES the outcome without writing
// any registry (the journal law writes its durable record first and commits
// the memory state only after a confirmed sync); content_v1/v1 make the
// strict settlement dedup on the model-INDEPENDENT identity too (the same
// weights x the same data settle ONCE, however often the weights are
// re-registered with different affine paperwork).
inline SettleOutcome settle_demand_claim(
        std::map<std::uint64_t, std::uint64_t>& settled,             // work_id -> MACs (per-epoch, the existing map)
        std::map<usefulwork::ContentId, std::uint64_t>& content_v2,  // cid_v2 -> first work_id (process-persistent, DEF-426 discipline)
        std::uint64_t work_id,
        const usefulwork::ContentId& cid_v2,   // caller derived: content_identity_v2(n, ic, model_cid)
        bool model_bound, bool provenanced,
        bool proof_verified, unsigned n,
        std::size_t a_n, std::size_t b_n, std::size_t c_n,
        const SettleExtras& ex = SettleExtras{},
        bool register_state = true,
        std::map<usefulwork::ContentId, std::uint64_t>* content_v1 = nullptr,
        const usefulwork::ContentId* v1 = nullptr) noexcept {
    if (!proof_verified) return {0, SettleReason::FAILED_PROOF};
    if (n <= 64 || n > usefulwork::CLAIM_N_MAX) return {0, SettleReason::OUT_OF_BAND};
    if (!model_bound) return {0, SettleReason::USEFULNESS_UNBOUND};
    if (!provenanced) return {0, SettleReason::USEFULNESS_UNPROVENANCED};
    if (ex.chain_declared && !ex.chain_ok) return {0, SettleReason::CHAIN_BROKEN};
    if (content_v1 && v1 && content_v1->count(*v1)) return {0, SettleReason::DUPLICATE_CONTENT};
    if (content_v2.count(cid_v2)) return {0, SettleReason::DUPLICATE_CONTENT_V2};
    if (settled.count(work_id)) return {0, SettleReason::REPLAYED_WORK_ID};
    // DEF-429: a rows_m claim pays the SEMANTIC arithmetic m*n*n (the zero-row
    // law re-derived); the undeclared path pays the historical shape law n^3
    // bit-for-bit unchanged. P20 (DEF-444): the array sizes are checked
    // against the (n,n,n) shape on BOTH paths.
    if (!pouw::shape_ok(n, n, n, a_n, b_n, c_n)) return {0, SettleReason::SHAPE_REFUSED};
    const std::uint64_t w = ex.rows_declared
        ? (ex.rows_ok ? usefulchain::semantic_macs(ex.rows_m, (unsigned)n) : 0)
        : pouw::weight_checked(n, n, n, a_n, b_n, c_n, 1);
    if (w == 0) return {0, SettleReason::SHAPE_REFUSED};
    if (register_state) {
        settled[work_id] = w;
        content_v2[cid_v2] = work_id;      // first verified claim wins (DEF-426 discipline)
        if (content_v1 && v1) (*content_v1)[*v1] = work_id;
    }
    return {w, SettleReason::SETTLED};
}

// (9) wire helpers: 64-hex <-> ContentId (fail-closed parse).
// NOTE: the parse reads EXACTLY 64 chars — the caller bounds the buffer (the
// submit handler checks p + 64 <= body.size(); the value may be followed by
// a JSON quote/comma, not a NUL).
inline bool cid_from_hex(const char* s, usefulwork::ContentId& out) noexcept {
    if (!s) return false;
    for (int k = 0; k < 32; ++k) {
        auto hx = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1; };
        const int hi = hx(s[2 * k]), lo = hx(s[2 * k + 1]);
        if (hi < 0 || lo < 0) return false;
        out[k] = (std::uint8_t)((hi << 4) | lo);
    }
    return true;
}

inline void cid_to_hex(const usefulwork::ContentId& cid, char out[65]) noexcept {
    for (int k = 0; k < 32; ++k) std::snprintf(out + k * 2, 3, "%02x", cid[k]);
    out[64] = '\0';
}

} // namespace hsma::usefuldemand
