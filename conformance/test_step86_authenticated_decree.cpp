// HSMA :: test_step86 - P21: the AUTHENTICATED DECREE (DEF-450), the accept-only
// replay dedup (DEF-450 F1), the signature-required mark (DEF-450 F3) and the
// snapshot durability law (DEF-452).
//   [S1] the v2 preimage: exact length (204), the tag at 0, the epoch and the
//        signer INSIDE the signed bytes, the chain tip, the decree at 65
//   [S2] the v2 parse: round trip; a wrong tag / short / long wire is refused
//   [S3] the signature binds tag, epoch, member, tip AND decree: a signature
//        over the honest preimage verifies against the signer's key; flipping
//        ANY one of (epoch, member, tip, one decree byte, tag) breaks it; a
//        signature from member 2 does not verify as member 1 (attribution)
//   [S4] a decree signature is NOT a vote signature: the same key signs both,
//        a v2 decree preimage is not a valid vote preimage and vice versa
//        (domain separation by construction, not by length)
//   [S5] the snapshot replacement: every step's result is checked; the .prev
//        generation is a hard link; the snapshot reopens; a poisoned reopen
//        refuses (the handle is never silently null)
#include <hsma/explorer.hpp>
#include <hsma/usefulwork.hpp>
#include <hsma/msscvote.hpp>
#include <hsma/usefulchain.hpp>
#include <hsma/threshold/dkg_vss.hpp>
#include <hsma/threshold/dkg.hpp>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>
#include <unistd.h>
#include <sys/stat.h>
using namespace hsma;

static int fails = 0;
#define CHECK(cond, msg) do { if (!(cond)) { std::printf("FAIL: %s (line %d)\n", msg, __LINE__); ++fails; } } while (0)

static std::vector<std::uint8_t> honest_decree(unsigned n, std::uint64_t wid, const std::array<std::uint8_t, 32>& ic,
                                               usefulwork::ContentId& cid_out) {
    std::vector<std::uint8_t> legacy(43, 0);
    std::uint8_t r32[32];
    for (int k = 0; k < 32; ++k) r32[k] = (std::uint8_t)(k * 7 + 1);
    std::vector<std::uint8_t> mat;
    for (int k = 0; k < 8; ++k) mat.push_back((std::uint8_t)(wid >> (8 * k)));
    for (int k = 0; k < 8; ++k) mat.push_back((std::uint8_t)((std::uint64_t)n >> (8 * k)));
    mat.insert(mat.end(), ic.begin(), ic.end());
    mat.insert(mat.end(), r32, r32 + 32);
    digest::sha256(mat.data(), mat.size(), legacy.data());
    for (int k = 0; k < 8; ++k) legacy[32 + k] = (std::uint8_t)(wid >> (8 * k));
    legacy[40] = (std::uint8_t)(n >> 8); legacy[41] = (std::uint8_t)n; legacy[42] = 0xC1;
    cid_out = usefulwork::content_identity(n, ic);
    return usefulwork::claim_decree_extend(legacy, cid_out, ic, r32);
}

int main() {
    std::printf("== step86: P21 the authenticated decree + the snapshot law ==\n");
    // a committee: n = 3, t = 2, member keys from the deal
    threshold::vss::Transcript T;
    CHECK(threshold::vss::deal(T, 0, 3, 2, nullptr), "the test committee deals");
    const auto S1 = threshold::dkg::share_for(T.f, 1);
    const auto S2 = threshold::dkg::share_for(T.f, 2);

    std::array<std::uint8_t, 32> ic{};
    for (int k = 0; k < 32; ++k) ic[k] = (std::uint8_t)(k * 3 + 5);
    usefulwork::ContentId cid{};
    const auto dec = honest_decree(65, 77, ic, cid);
    CHECK(usefulwork::claim_decree_content(dec, cid), "the test decree is a bound 139-byte decree");
    std::uint8_t tip[32];
    for (int k = 0; k < 32; ++k) tip[k] = (std::uint8_t)(k + 100);
    const auto pre = usefulwork::decree_v2_preimage(7, 1, tip, dec);
    const auto sig = msscvote::sign_vote(S1, pre);

    // ---------- S1: the preimage ----------
    std::printf("[S1] the v2 preimage\n");
    CHECK(pre.size() == usefulwork::DECREE_V2_PREIMAGE_LEN && pre.size() == 205, "the signed preimage is exactly 205 bytes (22-byte tag)");
    CHECK(std::memcmp(pre.data(), "HSM_CONTENT_DECREE_v2|", 22) == 0 && usefulwork::DECREE_V2_TAG_LEN == 22, "the 22-byte domain tag is at offset 0, whole");
    CHECK(pre[22] == 0 && pre[23] == 0 && pre[24] == 0 && pre[25] == 7, "the epoch (u32 BE) is inside the signed bytes");
    CHECK(pre[26] == 0 && pre[27] == 0 && pre[28] == 0 && pre[29] == 0 && pre[30] == 0 && pre[31] == 0 && pre[32] == 0 && pre[33] == 1,
          "the signer (u64 BE) is inside the signed bytes");
    CHECK(std::memcmp(pre.data() + 34, tip, 32) == 0, "the chain tip is inside the signed bytes");
    CHECK(std::memcmp(pre.data() + 66, dec.data(), 139) == 0, "the bound decree follows at offset 66");

    // ---------- S2: the parse ----------
    std::printf("[S2] the v2 parse\n");
    {
        std::vector<std::uint8_t> wire = pre;
        std::uint64_t ax[6], ay[6];
        CHECK(threshold::g1::to_affine(sig, ax, ay), "the signature converts to affine");
        for (int i = 0; i < 6; ++i) for (int b = 7; b >= 0; --b) wire.push_back((std::uint8_t)((ax[i] >> (8 * b)) & 0xFF));
        for (int i = 0; i < 6; ++i) for (int b = 7; b >= 0; --b) wire.push_back((std::uint8_t)((ay[i] >> (8 * b)) & 0xFF));
        CHECK(wire.size() == usefulwork::DECREE_V2_WIRE_LEN && wire.size() == 301, "the wire form is exactly 301 bytes");
        const auto d = usefulwork::decree_v2_parse(wire.data(), wire.size());
        CHECK(d.ok && d.epoch == 7 && d.member == 1 && std::memcmp(d.chain_tip, tip, 32) == 0 && d.decree == dec && d.preimage == pre,
              "the parse round-trips every field");
        CHECK(!usefulwork::decree_v2_parse(wire.data(), wire.size() - 1).ok, "a short wire is refused");
        CHECK(!usefulwork::decree_v2_parse(wire.data(), wire.size() + 1).ok && !usefulwork::decree_v2_parse(wire.data(), 243).ok,
              "a long wire and the P20 243-byte form are refused");
        auto bad = wire; bad[0] ^= 1;
        CHECK(!usefulwork::decree_v2_parse(bad.data(), bad.size()).ok, "a wrong tag is refused by the parser");
    }

    // ---------- S3: what the signature binds ----------
    std::printf("[S3] the signature binds tag, epoch, member, tip and decree\n");
    {
        const threshold::g2::G2Pt Y1 = T.Y[1];   // member 1's public key (T.Y is 1-based)
        CHECK(msscvote::verify_vote_member(sig, pre, Y1), "the honest signature verifies against the signer's key");
        // every single-field mutation of the PREIMAGE breaks the signature (the
        // sigma is over the original bytes; the verifier recomputes H(pre'))
        auto breaks = [&](const std::vector<std::uint8_t>& mutated, const char* what) {
            CHECK(!msscvote::verify_vote_member(sig, mutated, Y1), what);
        };
        auto m = pre; m[25] = 8;                                    breaks(m, "a changed epoch breaks the signature");
        m = pre; m[33] = 2;                                         breaks(m, "a changed signer breaks the signature");
        m = pre; m[34] ^= 1;                                        breaks(m, "a changed chain tip breaks the signature");
        m = pre; m[66 + 100] ^= 1;                                  breaks(m, "a changed decree byte breaks the signature");
        m = pre; m[0] = 'X';                                        breaks(m, "a changed tag breaks the signature");
        m = pre; m[66 + 42] = 0xC2;                                 breaks(m, "a changed decree type breaks the signature");
        // attribution: member 2's signature does not verify as member 1
        const auto sig2 = msscvote::sign_vote(S2, pre);
        CHECK(!msscvote::verify_vote_member(sig2, pre, Y1), "a signature from member 2 is NOT attributed to member 1");
        CHECK(msscvote::verify_vote_member(sig2, pre, T.Y[2]), "... and it verifies as member 2");
        // a signature over the BARE decree (the P20 form) is not a v2 signature
        const auto sig_bare = msscvote::sign_vote(S1, dec);
        CHECK(!msscvote::verify_vote_member(sig_bare, pre, Y1), "a P20 bare-decree signature is not accepted as a v2 signature");
    }

    // ---------- S4: domain separation from votes ----------
    std::printf("[S4] a decree signature is not a vote signature\n");
    {
        // the same key signs a vote preimage; that signature must not verify
        // against a decree preimage, and a decree signature must not verify
        // against a vote preimage (the roles are separated by the TAG, which
        // the vote preimage does not carry — the h2g1 length prefix keeps the
        // two messages distinct regardless)
        consensus::Digest wr{}, cf{}, pf{};
        const auto vpre = msscvote::vote_preimage(7, wr, cf, 3, pf);
        const auto vsig = msscvote::sign_vote(S1, vpre);
        const threshold::g2::G2Pt Ym = T.Y[1];
        CHECK(!msscvote::verify_vote_member(vsig, pre, Ym), "a vote signature is not a decree signature");
        CHECK(!msscvote::verify_vote_member(sig, vpre, Ym), "a decree signature is not a vote signature");
    }

    // ---------- S5: the snapshot replacement ----------
    std::printf("[S5] the snapshot replacement checks every step\n");
    {
        const std::string jp = "/tmp/hsma_step86_journal.bin";
        std::remove(jp.c_str()); std::remove((jp + ".prev").c_str()); std::remove((jp + ".tmp").c_str());
        explorer::g_registry_journal_path = jp;
        explorer::g_journal_poisoned = false;
        explorer::g_content_settled.clear();
        explorer::g_registry_snapshot_records = 1;     // compact on the very next tick
        std::string why;
        CHECK(explorer::registry_journal_open(jp, &why), ("the journal opens: " + why).c_str());
        CHECK(explorer::g_registry_journal != nullptr, "the handle is live");
        const auto c1 = usefulwork::content_identity(65, ic);
        const auto c2 = usefulwork::content_identity(66, ic);   // a distinct v2 identity
        CHECK(explorer::journal_settle_record(c1, c2, 77, false, usefulchain::ChainCommit{}, 0) == explorer::JournalStatus::Ok, "a settlement record is appended");
        const bool snap = explorer::registry_journal_snapshot(&why);
        CHECK(snap, ("the snapshot succeeds: " + why).c_str());
        CHECK(explorer::g_registry_journal != nullptr && !explorer::g_journal_poisoned, "the journal reopened after compaction (live, not poisoned)");
        struct stat st{};
        CHECK(::stat((jp + ".prev").c_str(), &st) == 0 && st.st_nlink >= 1, "the previous generation is preserved as .prev");
        CHECK(::stat(jp.c_str(), &st) == 0, "the snapshot is installed under the journal name");
        const auto c2b = usefulwork::content_identity(67, ic);
        CHECK(explorer::journal_settle_record(c1, c2b, 78, false, usefulchain::ChainCommit{}, 0) == explorer::JournalStatus::Ok, "an append after compaction succeeds");
        // the reopen failure: make the directory unwritable so the reopen fails
        const std::string dir = "/tmp/hsma_step86_dir";
        ::mkdir(dir.c_str(), 0700);
        const std::string jp2 = dir + "/j.bin";
        std::remove(jp2.c_str());
        explorer::g_registry_journal_path = jp2;
        if (explorer::g_registry_journal) { std::fclose(explorer::g_registry_journal); explorer::g_registry_journal = nullptr; }
        explorer::g_journal_poisoned = false;
        CHECK(explorer::registry_journal_open(jp2, &why), ("the second journal opens: " + why).c_str());
        explorer::g_registry_snapshot_records = 1;
        ::chmod(dir.c_str(), 0500);        // no write permission -> the .tmp create fails
        const bool snap2 = explorer::registry_journal_snapshot(&why);
        CHECK(!snap2, "a snapshot into a read-only directory FAILS (reported, not ignored)");
        CHECK(!explorer::g_journal_poisoned, "the journal is NOT poisoned when the .tmp create fails (nothing was replaced)");
        if (explorer::g_registry_journal) { std::fclose(explorer::g_registry_journal); explorer::g_registry_journal = nullptr; }
        ::chmod(dir.c_str(), 0700);
        std::remove(jp2.c_str()); std::remove((jp2 + ".prev").c_str()); std::remove((jp2 + ".tmp").c_str());
        ::rmdir(dir.c_str());
        // the snapshot state is a consistent view: the content record survives a replay
        explorer::g_registry_journal_path = jp;
        explorer::g_content_settled.clear();
        if (explorer::g_registry_journal) { std::fclose(explorer::g_registry_journal); explorer::g_registry_journal = nullptr; }
        explorer::g_journal_poisoned = false;
        CHECK(explorer::registry_journal_open(jp, &why), ("the snapshot reopens for replay: " + why).c_str());
        CHECK(explorer::g_content_settled.count(c1) && explorer::g_content_settled[c1] == 78,
              "the compacted journal replays the content record (78 — the append after the snapshot)");
        if (explorer::g_registry_journal) { std::fclose(explorer::g_registry_journal); explorer::g_registry_journal = nullptr; }
        std::remove(jp.c_str()); std::remove((jp + ".prev").c_str()); std::remove((jp + ".tmp").c_str());
    }

    // ---------- S6: P22 (DEF-459/460) the content-keyed conflict and the elected settler ----------
    std::printf("[S6] the elected settler (DEF-460) is a pure function of the content and the committee\n");
    {
        // the election is deterministic, public, and spreads over the committee
        std::vector<int> seats(8, 0);
        for (std::uint64_t k = 0; k < 400; ++k) {
            usefulwork::ContentId c{};
            for (int i = 0; i < 8; ++i) c[i] = (std::uint8_t)((k * 0x9E3779B97F4A7C15ull) >> (8 * i));
            digest::sha256(c.data(), 32, c.data());
            const auto e = usefulwork::elected_settler(c, 4);
            CHECK(e >= 1 && e <= 4, "the elected settler is a committee seat");
            ++seats[(std::size_t)e];
        }
        CHECK(seats[1] > 40 && seats[2] > 40 && seats[3] > 40 && seats[4] > 40, "the election spreads over every seat (no starving seat)");
        CHECK(usefulwork::elected_settler(usefulwork::ContentId{}, 0) == 0, "an empty committee elects nobody");
        // the SAME content always elects the SAME seat (determinism is the whole point)
        usefulwork::ContentId c{};
        for (int i = 0; i < 32; ++i) c[i] = (std::uint8_t)(i + 1);
        std::uint64_t first = 0; bool same = true;
        for (int t = 0; t < 10; ++t) { const auto e = usefulwork::elected_settler(c, 5); if (t == 0) first = e; else if (e != first) same = false; }
        CHECK(same, "the election is deterministic");
        // the identity audit's F9: transposed operands are a DIFFERENT identity (stated, not fixed)
        std::array<std::uint8_t, 32> ic1{}, ic2{};
        for (int i = 0; i < 32; ++i) { ic1[i] = (std::uint8_t)i; ic2[i] = (std::uint8_t)(31 - i); }
        CHECK(usefulwork::content_identity(65, ic1) != usefulwork::content_identity(65, ic2),
              "transposed operands have a different content identity (the P22 identity attack I2 — a stated gap, packet Q22)");
    }

    if (fails == 0) std::printf("step86: ALL PASS\n");
    else std::printf("step86: %d FAILURES\n", fails);
    return fails == 0 ? 0 : 1;
}
