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
inline constexpr unsigned CLAIM_N_MAX = 256;   // the work-API ceiling (the DEFAULT; --claim-n-max raises it, P23 DEF-464)
// P23 (DEF-464): the ceiling at run time. The 256 was TIER2_RUNG — a rung chosen
// for the node's OWN recompute budget (one 256^3 field GEMM = 629 ms on the P13
// host), not a limit of the proof system. A verifier that checks a sum-check
// instead of recomputing is not bound by it. Default 256 (bit-identical, CA-R398).
inline unsigned g_claim_n_max_runtime = CLAIM_N_MAX;
inline bool in_claim_band(unsigned n) noexcept { return n > 64 && n <= g_claim_n_max_runtime; }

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
    if (!in_claim_band(n)) return 0;                  // outside the claim band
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
                                  std::size_t a_n, std::size_t b_n, std::size_t c_n,
                                  bool register_state = true) noexcept {
    // P20 (DEF-444): register_state=false computes the credit without writing
    // (the journal law commits the memory state only after its durable record)
    if (!proof_verified) return 0;
    if (!in_claim_band(n)) return 0;                  // outside the claim band
    const ContentId cid = content_identity(n, ic);
    if (content_settled.count(cid)) return 0;          // (e): the content settles ONCE
    if (settled.count(work_id)) return 0;              // (a): the work id settles once per epoch
    const std::uint64_t w = pouw::weight_checked(n, n, n, a_n, b_n, c_n, 1);
    if (w == 0) return 0;                              // the shape law refused
    if (register_state) {
        settled[work_id] = w;
        content_settled[cid] = work_id;                // first verified claim wins
    }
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
inline constexpr std::size_t CLAIM_DECREE_CONTENT_LEN = 43 + 32 + 32 + 32;   // 139 (P20: bound form)
inline constexpr std::uint8_t CLAIM_DECREE_TYPE = 0xC1;
inline std::vector<std::uint8_t> claim_decree_extend(const std::vector<std::uint8_t>& legacy,
                                                     const ContentId& cid, const std::array<std::uint8_t, 32>& ic,
                                                     const std::uint8_t* result_first32) {
    // P20 (DEF-445): the content decree is BOUND — it carries ic and the first 32
    // bytes of the result, so a receiver can recompute claim_id = SHA256(work_id ||
    // n || ic || result32) and cid = content_identity(n, ic): the folded digest
    // COVERS the content id (a decree cannot be re-tailored to other content).
    std::vector<std::uint8_t> out(legacy);
    out.insert(out.end(), cid.begin(), cid.end());
    out.insert(out.end(), ic.begin(), ic.end());
    out.insert(out.end(), result_first32, result_first32 + 32);
    return out;
}
// true iff payload is a well-formed BOUND content claim decree (139 bytes, type
// at 42) whose digest and content id are consistent with the carried fields
inline bool claim_decree_content(const std::vector<std::uint8_t>& payload, ContentId& cid_out,
                                 std::array<std::uint8_t, 32>* ic_out = nullptr,
                                 std::uint64_t* work_id_out = nullptr, unsigned* n_out = nullptr) {
    if (payload.size() != CLAIM_DECREE_CONTENT_LEN || payload[42] != CLAIM_DECREE_TYPE) return false;
    std::array<std::uint8_t, 32> ic{};
    std::uint8_t r32[32];
    for (int k = 0; k < 32; ++k) {
        cid_out[(std::size_t)k] = payload[CLAIM_DECREE_LEGACY_LEN + k];
        ic[(std::size_t)k] = payload[CLAIM_DECREE_LEGACY_LEN + 32 + k];
        r32[k] = payload[CLAIM_DECREE_LEGACY_LEN + 64 + k];
    }
    if (ic_out) *ic_out = ic;
    std::uint64_t wid = 0;
    for (int k = 0; k < 8; ++k) wid |= (std::uint64_t)payload[32 + k] << (8 * k);
    const unsigned n = (unsigned)((payload[40] << 8) | payload[41]);
    if (work_id_out) *work_id_out = wid;
    if (n_out) *n_out = n;
    // the binding: the digest must be the claim id of THESE fields, and the
    // content id the identity of THIS content
    std::vector<std::uint8_t> mat;
    for (int k = 0; k < 8; ++k) mat.push_back((std::uint8_t)(wid >> (8 * k)));
    for (int k = 0; k < 8; ++k) mat.push_back((std::uint8_t)((std::uint64_t)n >> (8 * k)));
    mat.insert(mat.end(), ic.begin(), ic.end());
    mat.insert(mat.end(), r32, r32 + 32);
    std::array<std::uint8_t, 32> want{};
    digest::sha256(mat.data(), mat.size(), want.data());
    for (int k = 0; k < 32; ++k) if (want[(std::size_t)k] != payload[(std::size_t)k]) return false;
    const ContentId want_cid = content_identity(n, ic);
    return want_cid == cid_out;
}
// ── P22 (DEF-460): the ELECTED SETTLER (the packet's 5.4, behind --settle-law
// elected). The partition attack showed that no amount of gossip makes a
// settlement once-only across nodes that cannot hear each other: both credit,
// and the conflict is only ever DETECTED afterwards. The only mechanism that
// needs no communication is to make the RIGHT to settle a content a pure
// function of the content and the public committee:
//     settler(cid) = 1 + ( int(cid) mod n )
// A node settles a content only when settler(cid) == its own member id; a
// decree for content this node is NOT entitled to settle is refused (and
// marked), whoever signed it. Two honest nodes therefore never both credit
// the same content under ANY message order or partition — at most the one
// elected node does. The election is UNWEIGHTED and PUBLIC; it is a liveness
// trade (a partitioned elected node stalls that content), stated, not hidden.
inline std::uint64_t elected_settler(const ContentId& cid, std::uint64_t n_members) noexcept {
    if (n_members == 0) return 0;
    std::uint64_t v = 0;                       // the low 64 bits of the identity, big-endian
    for (int i = 0; i < 8; ++i) v = (v << 8) | cid[(std::size_t)i];
    return 1 + (v % n_members);
}
inline bool claim_decree_is_legacy(const std::vector<std::uint8_t>& payload) {
    return payload.size() == CLAIM_DECREE_LEGACY_LEN && payload[42] == CLAIM_DECREE_TYPE;
}

// ── P21 (DEF-450): the AUTHENTICATED DECREE (the packet's 5.2, behind
// --decree-law content-v2). The P20 bound decree (139 B) is internally
// consistent but its SIGNATURE preimage is the bare decree: no tag, no epoch,
// no signer, no chain tip. Three consequences the identity audit found (F1,
// F2, F5): replay protection was a 256-entry FNV FIFO that any peer could
// flush; a decree was folded into whatever epoch it arrived in; and nothing
// separated a decree signature from a vote signature except the length.
// THE LAW: the signed message is
//   "HSM_CONTENT_DECREE_v2|" (22) || epoch(u32 BE) || member(u64 BE)
//   || chain_tip(32) || decree(139)                                      = 205 bytes
// and the wire form is that message || sigma(96) = 301 bytes. The member id, the epoch
// and the chain tip are INSIDE the signature. A receiver requires:
//   tag, its own current epoch (a decree is for the epoch it was settled in),
//   a chain tip equal to its own current accumulator tip, the claim binding
//   (claim_decree_content) and one pairing against the CLAIMED member's key.
// A replay of a decree from an earlier epoch or an earlier tip fails the
// epoch/tip equality; a replay within the same (epoch, tip) is a no-op mark.
// Replay protection no longer depends on a FIFO.
inline constexpr char DECREE_V2_TAG[] = "HSM_CONTENT_DECREE_v2|";
inline constexpr std::size_t DECREE_V2_TAG_LEN = sizeof(DECREE_V2_TAG) - 1;                        // 22 (derived, never typed)
inline constexpr std::size_t DECREE_V2_PREIMAGE_LEN = DECREE_V2_TAG_LEN + 4 + 8 + 32 + CLAIM_DECREE_CONTENT_LEN;   // 205
inline constexpr std::size_t DECREE_V2_WIRE_LEN = DECREE_V2_PREIMAGE_LEN + 96;                      // 301

inline std::vector<std::uint8_t> decree_v2_preimage(std::uint32_t epoch, std::uint64_t member,
                                                    const std::uint8_t chain_tip[32],
                                                    const std::vector<std::uint8_t>& decree139) {
    std::vector<std::uint8_t> b;
    b.reserve(DECREE_V2_PREIMAGE_LEN);
    b.insert(b.end(), DECREE_V2_TAG, DECREE_V2_TAG + DECREE_V2_TAG_LEN);
    for (int i = 3; i >= 0; --i) b.push_back((std::uint8_t)(epoch >> (8 * i)));
    for (int i = 7; i >= 0; --i) b.push_back((std::uint8_t)(member >> (8 * i)));
    b.insert(b.end(), chain_tip, chain_tip + 32);
    b.insert(b.end(), decree139.begin(), decree139.end());
    return b;
}

struct DecreeV2 {
    std::uint32_t epoch{};
    std::uint64_t member{};
    std::uint8_t chain_tip[32]{};
    std::vector<std::uint8_t> decree;       // the 139-byte bound decree
    std::uint8_t sigma[96]{};               // the BLS partial (x || y, each 6 limbs BE)
    std::vector<std::uint8_t> preimage;     // the 204 signed bytes
    bool ok{false};
};
// parse the 300-byte wire form (no cryptography here; the caller verifies)
inline DecreeV2 decree_v2_parse(const std::uint8_t* p, std::size_t len) {
    DecreeV2 d{};
    if (len != DECREE_V2_WIRE_LEN) return d;
    for (std::size_t i = 0; i < DECREE_V2_TAG_LEN; ++i) if (p[i] != (std::uint8_t)DECREE_V2_TAG[i]) return d;
    for (int i = 0; i < 4; ++i) d.epoch = (d.epoch << 8) | p[DECREE_V2_TAG_LEN + i];
    for (int i = 0; i < 8; ++i) d.member = (d.member << 8) | p[DECREE_V2_TAG_LEN + 4 + i];
    std::memcpy(d.chain_tip, p + DECREE_V2_TAG_LEN + 12, 32);
    d.decree.assign(p + DECREE_V2_TAG_LEN + 44, p + DECREE_V2_TAG_LEN + 44 + CLAIM_DECREE_CONTENT_LEN);
    std::memcpy(d.sigma, p + DECREE_V2_PREIMAGE_LEN, 96);
    d.preimage.assign(p, p + DECREE_V2_PREIMAGE_LEN);
    d.ok = true;
    return d;
}


// P20 (DEF-444): THE DECREE-DIGEST MAP. A claim decree's first 32 bytes are a
// SHA-256 digest, uniform over 2^256; the field modulus p is a 255-bit prime,
// so ~75% of digests are NOT canonical field elements. Before this law such
// a digest was parsed as ZERO (the parse result's `ok` was discarded): the
// claim's identity was absent from the fold for three claims in four. THE
// LAW: a canonical digest folds as itself (unchanged — the golden vectors
// stay bit-identical); a non-canonical digest folds as the first canonical
// SHA-256("HSM_DECREE_MAP_v1|" || digest || le64(nonce)) for nonce = 0, 1, ...
// (rejection sampling, the codebase's own iv_of pattern). Deterministic for
// every honest node; never zero; a different digest maps to a different
// element except with SHA-256 collision probability.
inline fp::fe decree_digest_to_field(const std::uint8_t* p32) noexcept {
    std::byte b[32];
    for (int i = 0; i < 32; ++i) b[i] = std::byte(p32[i]);
    const auto r = fp::fe_from_le_bytes(b);            // DEC-105: canonical-only
    if (r.ok) return r.value;
    static constexpr char TAG[] = "HSM_DECREE_MAP_v1|";
    for (std::uint64_t nonce = 0;; ++nonce) {
        std::uint8_t msg[sizeof(TAG) - 1 + 32 + 8], dig[32];
        std::size_t o = 0;
        std::memcpy(msg + o, TAG, sizeof(TAG) - 1); o += sizeof(TAG) - 1;
        std::memcpy(msg + o, p32, 32); o += 32;
        for (int k = 0; k < 8; ++k) msg[o + (std::size_t)k] = (std::uint8_t)(nonce >> (8 * k));
        digest::sha256(msg, sizeof(msg), dig);
        for (int i = 0; i < 32; ++i) b[i] = std::byte(dig[i]);
        const auto c = fp::fe_from_le_bytes(b);
        if (c.ok) return c.value;                      // expected after 4 tries (p/2^256 = 0.25 accept per hash)
    }
}
} // namespace hsma::usefulwork
