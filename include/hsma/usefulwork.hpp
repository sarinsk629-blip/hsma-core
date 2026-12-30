// HSMA :: usefulwork.hpp - P8: the useful-work SETTLEMENT law.
//
// The November 2026 external review's integration question Q1: "whether
// external PoUW proofs can influence actual consensus weight." The registry,
// verification and record surfaces existed (work API -> v2 proof ->
// commitment swap gate -> claim-decree fold -> rotating verifier pool); the
// SETTLEMENT did not: a verified external claim earned zero weight anywhere.
// This header is the missing law, in ONE definition shared by the node and
// conformance:
//
//   a) CREDIT LAW  — a claim settles ONLY when its proof verified (the
//      caller's gvok) and its shape validated; the credited amount is the
//      MEASURED mac_count of the claimed shape (weight_checked), never an
//      advertised number. Zero work pays zero. A work id settles ONCE —
//      a replayed or edited claim cannot double-pay.
//   b) TAIL LAW    — the epoch header carries (weight, claims). The pair
//      must be arithmetically POSSIBLE for the work API's fleet band
//      (claims fold only for 64 < n <= 256, so each claim's MACs lie in
//      [65^3, 256^3]): claims==0 => weight==0; otherwise
//      claims*65^3 <= weight <= claims*256^3. An impossible pair is a
//      protocol violation and carries no weight.
//   c) GATE LAW    — a counterparty's useful weight is creditable ONLY
//      inside the epoch digest-AGREEMENT gate (the same gate the epoch
//      GEMM weight uses). No node unilaterally grows its voice: settlement
//      follows recheck, not declaration.
//   d) VOICE LAW   — settled MACs enter the stake registry as useful-work
//      bonds; the consensus voice is the cluster-capped ACTIVE stake (the
//      P5-E caps apply unchanged — useful work cannot buy unlimited
//      weight), and the voice replaces the testnet default exactly as the
//      DEF-255-era comment promised ("stake-derived weight replaces this
//      when the economic layer is bound to real bonds").
//   e) CONTENT LAW — settlement credits the CONTENT of the computation, not
//      the paperwork around it (DEF-426, the Dec-2026 duplicate-work audit):
//      the canonical workload identity is SHA256(domain || n || ic) — the
//      exact input bytes (ic binds le(A)||le(B)) plus the shape, and
//      DELIBERATELY NOT the work_id, the submitter, the node, or the epoch.
//      The same (n, A, B) submitted again under a fresh work id, in a later
//      epoch, or from any other path settles ZERO: the computation already
//      happened, its result is already known, re-running it creates no new
//      useful work. Legitimate repeated inference is untouched: a new input
//      batch is a different ic, a different identity, full credit. First
//      verified claim of a content identity wins; the registry is
//      process-persistent (it must NOT clear at the epoch ceremony reset —
//      that clearing is exactly the cross-epoch replay hole the audit
//      found in g_useful_settled).
//
// MACs are stake units 1:1. The unit binding (MACs -> token) is the
// registered community-governance decision (P5-E testnet scope).
#pragma once
#include <hsma/pouw.hpp>
#include <hsma/econ/stake.hpp>
#include <hsma/sha256.hpp>
#include <vector>
#include <cstdint>
#include <map>
#include <array>
#include <cstring>

namespace hsma::usefulwork {

// the fleet band, stated ONCE (mirrors explorer's work-API law: n in [1,256],
// claims record only n > 64)
inline constexpr unsigned CLAIM_N_MIN = 65;    // smallest claimable rung
inline constexpr unsigned CLAIM_N_MAX = 256;   // the work-API ceiling

// (a) the credit law — the PRIMITIVE, epoch-scoped form (what test_step72
// pins): one work id settles once per epoch, zero for failed/forged claims
// and out-of-band shapes. Production settlement runs the COMPOSED overload
// below (credit + content). Returns the settled amount (0 = nothing settled).
inline std::uint64_t settle_claim(std::map<std::uint64_t, std::uint64_t>& settled,
                                  std::uint64_t work_id,
                                  bool proof_verified,
                                  unsigned n,
                                  std::size_t a_n, std::size_t b_n, std::size_t c_n) noexcept {
    if (!proof_verified) return 0;
    if (n <= 64 || n > CLAIM_N_MAX) return 0;          // outside the claim band
    if (settled.count(work_id)) return 0;              // once-only law
    const std::uint64_t w = pouw::weight_checked(n, n, n, a_n, b_n, c_n, 1);
    if (w == 0) return 0;                              // the shape law refused
    settled[work_id] = w;
    return w;
}

// (e) the CONTENT LAW (DEF-426): the canonical workload identity.
//   cid = SHA256("HSMA/POUW/WORK-CONTENT/v1" || le32(n) || ic)
// ic = SHA256(le(A)||le(B)) already binds the exact input bytes; n binds the
// shape. Everything else — work_id, submitter, node, epoch — is excluded ON
// PURPOSE: two submissions with the same identity are the same computation,
// wherever and whenever they arrive. Float-free, allocation-free, the same
// digest::sha256 the claim identity uses. Independent re-derivation is a
// one-liner in any language (the test ships the pure-Python mirror).
using ContentId = std::array<std::uint8_t, 32>;
inline ContentId content_identity(unsigned n, const std::array<std::uint8_t, 32>& ic) noexcept {
    static const char DOMAIN[] = "HSMA/POUW/WORK-CONTENT/v1";   // 25 bytes + NUL
    std::uint8_t buf[sizeof(DOMAIN) - 1 + 4 + 32];
    std::memcpy(buf, DOMAIN, sizeof(DOMAIN) - 1);
    const std::size_t off = sizeof(DOMAIN) - 1;
    buf[off + 0] = (std::uint8_t)(n);           // le32(n): the house byte order
    buf[off + 1] = (std::uint8_t)(n >> 8);      // (put64 in the fold site is LE too)
    buf[off + 2] = (std::uint8_t)(n >> 16);
    buf[off + 3] = (std::uint8_t)(n >> 24);
    std::memcpy(buf + off + 4, ic.data(), 32);
    ContentId cid{};
    digest::sha256(buf, sizeof(buf), cid.data());
    return cid;
}

// (a+e) the COMPOSED settlement law — the form the node runs (DEF-426):
// content-identity dedup FIRST (a duplicate earns nothing no matter what its
// paperwork says), then the primitive credit law. The content registry is
// CALLER-OWNED so the node controls its lifetime explicitly (process-
// persistent; the epoch ceremony reset must not touch it). Returns the
// settled amount; 0 for a duplicate content identity, a replayed work id, a
// failed proof, an out-of-band shape, or a shape the weight law refused.
inline std::uint64_t settle_claim(std::map<std::uint64_t, std::uint64_t>& settled,
                                  std::map<ContentId, std::uint64_t>& content_settled,
                                  std::uint64_t work_id,
                                  const std::array<std::uint8_t, 32>& ic,
                                  bool proof_verified,
                                  unsigned n,
                                  std::size_t a_n, std::size_t b_n, std::size_t c_n) noexcept {
    if (!proof_verified) return 0;
    if (n <= 64 || n > CLAIM_N_MAX) return 0;          // outside the claim band
    const ContentId cid = content_identity(n, ic);
    if (content_settled.count(cid)) return 0;          // (e): the content settles ONCE
    if (settled.count(work_id)) return 0;              // (a): the work id settles once per epoch
    const std::uint64_t w = pouw::weight_checked(n, n, n, a_n, b_n, c_n, 1);
    if (w == 0) return 0;                              // the shape law refused
    settled[work_id] = w;
    content_settled[cid] = work_id;                    // first verified claim wins
    return w;
}

// (b) the tail law: is (weight, claims) an arithmetically possible pair?
inline bool tail_law_ok(std::uint64_t weight, std::uint32_t claims) noexcept {
    if (claims == 0) return weight == 0;
    const std::uint64_t lo = (std::uint64_t)claims * (std::uint64_t)CLAIM_N_MIN * CLAIM_N_MIN * CLAIM_N_MIN;
    const std::uint64_t hi = (std::uint64_t)claims * (std::uint64_t)CLAIM_N_MAX * CLAIM_N_MAX * CLAIM_N_MAX;
    return weight >= lo && weight <= hi;               // u64-safe: 256^3 * claims fits
}

// (b-v2, DEF-429/P13): the tail law for --shape-law exact nodes. A rows_m
// claim credits its SEMANTIC arithmetic m*n*n >= 1*65*65, so the honest
// per-claim floor drops from 65^3 to 65^2 (one semantic row); the ceiling is
// unchanged. Versioned in the DEC register — NOT a silent relaxation: a node
// only runs this law with the loud --shape-law exact boot flag, and the
// migration is stated in docs/PROTOCOL_REVIEW_PACKET.md (reviewer question
// Q6: is 65^2 the right floor?).
inline bool tail_law_ok_v2(std::uint64_t weight, std::uint32_t claims) noexcept {
    if (claims == 0) return weight == 0;
    const std::uint64_t lo = (std::uint64_t)claims * (std::uint64_t)CLAIM_N_MIN * CLAIM_N_MIN;
    const std::uint64_t hi = (std::uint64_t)claims * (std::uint64_t)CLAIM_N_MAX * CLAIM_N_MAX * CLAIM_N_MAX;
    return weight >= lo && weight <= hi;
}

// (c) the gate law: settlement follows recheck.
inline bool settle_permitted(bool epoch_digest_agrees) noexcept {
    return epoch_digest_agrees;
}

// (d) the voice law: the member's consensus voice is its cluster-capped
// ACTIVE stake. A member with no bonds has no stake voice (the caller
// keeps its roster/default weight until the first bond activates).
inline std::uint64_t voice_of(const econ::StakeRegistry& reg,
                              std::uint64_t member) noexcept {
    return reg.cluster_capped_weight(member);
}

// ── P19 (DEF-441): the CONTENT-BEARING CLAIM DECREE (the packet's 5.1,
// implemented behind --decree-law content; the legacy payload is unchanged)
//   legacy : [digest(32)][work_id(8)][n(2)][0xC1]                      = 43 bytes
//   content: legacy || content_id(32)                                   = 75 bytes
// The fold hashes the FIRST 32 bytes only (the chain tip), so the hash chain
// and pi_E are identical under both laws; the type byte stays at offset 42.
inline constexpr std::size_t CLAIM_DECREE_LEGACY_LEN = 43;
inline constexpr std::size_t CLAIM_DECREE_CONTENT_LEN = 75;
inline constexpr std::uint8_t CLAIM_DECREE_TYPE = 0xC1;
inline std::vector<std::uint8_t> claim_decree_extend(const std::vector<std::uint8_t>& legacy,
                                                     const ContentId& cid) {
    std::vector<std::uint8_t> out(legacy);
    out.insert(out.end(), cid.begin(), cid.end());
    return out;
}
// true iff payload is a well-formed CONTENT claim decree (75 bytes, type at 42)
inline bool claim_decree_content(const std::vector<std::uint8_t>& payload, ContentId& cid_out) {
    if (payload.size() != CLAIM_DECREE_CONTENT_LEN) return false;
    if (payload[42] != CLAIM_DECREE_TYPE) return false;
    for (int k = 0; k < 32; ++k) cid_out[(std::size_t)k] = payload[CLAIM_DECREE_LEGACY_LEN + k];
    return true;
}
inline bool claim_decree_is_legacy(const std::vector<std::uint8_t>& payload) {
    return payload.size() == CLAIM_DECREE_LEGACY_LEN && payload[42] == CLAIM_DECREE_TYPE;
}

} // namespace hsma::usefulwork
