// Step-70 conformance (P6): UPTIME_PROOF v2 — the SIGNED heartbeat receipt
// (DEF-410). The v1 payload was 28 UNVERIFIED bytes: any session peer could
// credit any member's uptime ledger by naming it — the same forgery class
// DEF-390 killed in the beacon, alive in the PoUW receipt path.
//
//  P0  the wire law: preimage 36 B (TAG || epoch BE || round BE || uptime BE),
//      wire 140 B (preimage || sigma(96) || member-claim(8)); encode->decode
//      roundtrip exact
//  P1  CA-R375a happy path: sign with member j's share, ONE pairing against
//      T.Y[j] — accepted
//  P2  the forged-claim kill: signed by member 1, claimed as member 2 —
//      the pairing against Y[2] FAILS (the claim is checked, never trusted)
//  P3  the tamper kill: one flipped byte in the transported uptime_s — FAILS
//  P4  the legacy kill: the old 28-B unsigned payload — decode rejects
//      (forgery by construction)
//  P5  the truncation/oversize kill: 139 B and 141 B — decode rejects
//  P6  the inf-sigma guard: encode with an uninitalizable point propagates
//      a short payload — decode rejects
//  P7  CA-R375c replay law (pure): first receipt accepted; equal round,
//      lower round rejected; advance accepted; stale epoch is the caller's
//      gate (node-side) — the pure law documents the round half
//  P8  CA-R375b credit law (pure): first credit due; not due at +299 s;
//      due at exactly +300 s — the receiver's clock bounds inflation
//  P9  the domain-separation kill: a receipt signature over a DIFFERENT
//      preimage (the vote preimage) — FAILS against the uptime preimage
#include <hsma/msscvote.hpp>
#include <hsma/threshold/m2.hpp>
#include <hsma/threshold/dkg.hpp>
#include <hsma/threshold/dkg_vss.hpp>
#include <cstdio>
#include <cstring>
using namespace hsma;
static int failures = 0;
#define CHK(c, m) do { if (!(c)) { std::printf("FAIL: %s (line %d)\n", m, __LINE__); ++failures; } } while (0)

int main() {
    std::printf("=== test_step70: UPTIME_PROOF v2 (DEF-410, CA-R375a..c) ===\n");

    // ---- setup: a real DKG transcript, the roster keys, member shares ----
    threshold::vss::Transcript T{};
    CHK(threshold::vss::deal(T, 70, 4, 2), "setup: DKG deal n=4 t=2");
    const threshold::Fr s1 = threshold::dkg::share_for(T.f, 1);
    const threshold::Fr s2 = threshold::dkg::share_for(T.f, 2);

    // ---- P0: the wire law ----
    {
        const auto pre = msscvote::uptime_preimage(7, 4242, 1500);
        CHK(pre.size() == msscvote::UPTIME_PREIMAGE_SIZE, "P0: preimage is 36 B");
        CHK(std::memcmp(pre.data(), "HSM_UPTIME_RCPT1", 16) == 0, "P0: TAG prefix");
        CHK(pre[16] == 0 && pre[17] == 0 && pre[18] == 0 && pre[19] == 7, "P0: epoch BE at [16..19]");
        std::uint64_t rd = 0; for (int i = 0; i < 8; ++i) rd = (rd << 8) | pre[20 + i];
        CHK(rd == 4242, "P0: round BE at [20..27]");
        std::uint64_t us = 0; for (int i = 0; i < 8; ++i) us = (us << 8) | pre[28 + i];
        CHK(us == 1500, "P0: uptime_s BE at [28..35]");

        auto sig = msscvote::sign_uptime(s1, pre);
        auto msg = msscvote::encode_uptime_v2(7, 4242, 1500, sig, 1);
        CHK(msg.type == 0x0A, "P0: wire type 0x0A");
        CHK(msg.payload.size() == msscvote::UPTIME_WIRE, "P0: wire is 140 B");
        auto du = msscvote::decode_uptime(msg);
        CHK(du.ok, "P0: decode ok");
        CHK(du.epoch == 7 && du.round == 4242 && du.uptime_s == 1500 && du.member == 1,
            "P0: roundtrip fields exact");
    }

    // ---- P1: the happy path (one pairing) ----
    {
        auto pre = msscvote::uptime_preimage(7, 100, 300);
        auto sig = msscvote::sign_uptime(s1, pre);
        CHK(msscvote::verify_vote_member(sig, pre, T.Y[1]),
            "P1: member 1's receipt verifies against Y[1]");
    }

    // ---- P2: the forged-claim kill ----
    {
        auto pre = msscvote::uptime_preimage(7, 101, 300);
        auto sig = msscvote::sign_uptime(s1, pre);          // signed by member 1
        CHK(!msscvote::verify_vote_member(sig, pre, T.Y[2]),
            "P2: member-1 signature FAILS against claimed Y[2]");
        CHK(!msscvote::verify_vote_member(sig, pre, T.Y[3]),
            "P2: member-1 signature FAILS against Y[3]");
    }

    // ---- P3: the tamper kill ----
    {
        auto msg = msscvote::encode_uptime_v2(7, 102, 300,
            msscvote::sign_uptime(s1, msscvote::uptime_preimage(7, 102, 300)), 2);
        auto du = msscvote::decode_uptime(msg);
        CHK(du.ok, "P3: decode ok pre-tamper");
        msg.payload[35] ^= 0x01;                             // flip a claimed-uptime byte
        auto pre2 = msscvote::uptime_preimage(du.epoch, du.round, du.uptime_s);
        CHK(!msscvote::verify_vote_member(du.sigma, pre2, T.Y[2]),
            "P3: tampered uptime_s FAILS the pairing");
    }

    // ---- P4: the legacy kill (28-B unsigned payload) ----
    {
        p2p::Message legacy; legacy.type = 0x0A;
        legacy.payload.assign(28, 0);
        legacy.payload[0] = 2;                               // attacker names member 2
        CHK(!msscvote::decode_uptime(legacy).ok,
            "P4: the 28-B unsigned form is rejected at decode");
    }

    // ---- P5: truncation / oversize ----
    {
        auto msg = msscvote::encode_uptime_v2(7, 103, 300,
            msscvote::sign_uptime(s2, msscvote::uptime_preimage(7, 103, 300)), 2);
        p2p::Message short_msg = msg; short_msg.payload.pop_back();
        p2p::Message long_msg = msg; long_msg.payload.push_back(0);
        CHK(!msscvote::decode_uptime(short_msg).ok, "P5: 139 B rejected");
        CHK(!msscvote::decode_uptime(long_msg).ok, "P5: 141 B rejected");
    }

    // ---- P6: the inf-sigma guard ----
    {
        threshold::g1::Pt inf{};
        auto msg = msscvote::encode_uptime_v2(7, 104, 300, inf, 2);
        CHK(msg.payload.size() != msscvote::UPTIME_WIRE, "P6: inf sigma -> short payload");
        CHK(!msscvote::decode_uptime(msg).ok, "P6: short payload rejected at decode");
    }

    // ---- P7: the replay law (pure) ----
    {
        CHK(msscvote::uptime_round_fresh(5, 0, false), "P7: first receipt (no last) fresh");
        CHK(!msscvote::uptime_round_fresh(9, 9, true), "P7: equal round NOT fresh");
        CHK(!msscvote::uptime_round_fresh(8, 9, true), "P7: lower round NOT fresh");
        CHK(msscvote::uptime_round_fresh(10, 9, true), "P7: advance fresh");
    }

    // ---- P8: the receiver-clock credit law (pure) ----
    {
        CHK(msscvote::uptime_credit_due(0, 5, false), "P8: first credit due (no last)");
        CHK(!msscvote::uptime_credit_due(0, 0, true), "P8: credit at second 0 not instantly repeatable");
        CHK(!msscvote::uptime_credit_due(100, 399, true), "P8: +299 s NOT due");
        CHK(msscvote::uptime_credit_due(100, 400, true), "P8: exactly +300 s due");
        CHK(msscvote::uptime_credit_due(100, 10000, true), "P8: long gap due");
    }

    // ---- P9: domain separation ----
    {
        auto vote_pre = msscvote::vote_preimage(7, consensus::Digest{},
            consensus::Digest{}, 104, consensus::Digest{});
        auto sig = msscvote::sign_uptime(s1, vote_pre);      // signed over the WRONG domain
        auto up_pre = msscvote::uptime_preimage(7, 104, 300);
        CHK(!msscvote::verify_vote_member(sig, up_pre, T.Y[1]),
            "P9: a vote-domain signature FAILS the uptime preimage");
    }

    if (failures == 0) std::printf("test_step70: ALL PASS\n");
    else std::printf("test_step70: %d FAILURES\n", failures);
    return failures == 0 ? 0 : 1;
}
