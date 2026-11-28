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
//
// MACs are stake units 1:1. The unit binding (MACs -> token) is the
// registered community-governance decision (P5-E testnet scope).
#pragma once
#include <hsma/pouw.hpp>
#include <hsma/econ/stake.hpp>
#include <cstdint>
#include <map>

namespace hsma::usefulwork {

// the fleet band, stated ONCE (mirrors explorer's work-API law: n in [1,256],
// claims record only n > 64)
inline constexpr unsigned CLAIM_N_MIN = 65;    // smallest claimable rung
inline constexpr unsigned CLAIM_N_MAX = 256;   // the work-API ceiling

// (a) the credit law. Returns the settled amount (0 = nothing settled).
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

// (b) the tail law: is (weight, claims) an arithmetically possible pair?
inline bool tail_law_ok(std::uint64_t weight, std::uint32_t claims) noexcept {
    if (claims == 0) return weight == 0;
    const std::uint64_t lo = (std::uint64_t)claims * (std::uint64_t)CLAIM_N_MIN * CLAIM_N_MIN * CLAIM_N_MIN;
    const std::uint64_t hi = (std::uint64_t)claims * (std::uint64_t)CLAIM_N_MAX * CLAIM_N_MAX * CLAIM_N_MAX;
    return weight >= lo && weight <= hi;               // u64-safe: 256^3 * claims fits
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

} // namespace hsma::usefulwork
