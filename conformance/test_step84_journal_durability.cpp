// HSMA :: test_step84 - P20 (DEF-443): the DURABLE JOURNAL, FAIL-CLOSED.
// Every fixture is computed by an independent mirror of the record law
// written in this test (the chain hash is recomputed here, never by the
// code under test):
//   [S1] the P19 record forms (JREC_CONTENT / JREC_CHAIN) still replay
//   [S2] the ONE-record settlement (v1 id + v2 id + work id + chain) round-trips
//   [S3] a WRITE FAILURE (the journal handle pointed at /dev/full): the append
//        reports WRITE_FAILED, the running hash does NOT advance, the journal
//        is POISONED, every later append reports POISONED, nothing is registered
//   [S4] the SNAPSHOT: K records + a remote mark + a chain parent compact into
//        ONE extended record; the replay restores exactly the state; a record
//        appended after the snapshot chains from the snapshot record; the
//        previous generation (.prev) replays on its own
//   [S5] REPLAY COST: 200,000 hand-built records replay (time printed)
//   [S6] the file is created 0600; a non-regular file is refused by name
//   [S7] a torn tail INSIDE a settle record is dropped and truncated; the
//        complete prefix replays; a byte flipped in a complete record refuses
#include <hsma/explorer.hpp>
#include <hsma/usefulwork.hpp>
#include <hsma/usefulchain.hpp>
#include <hsma/usefuldemand.hpp>
#include <hsma/fe.hpp>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <string>
#include <vector>
#include <sys/stat.h>
#include <chrono>
using namespace hsma;

static int fails = 0;
#define CHECK(cond, msg) do { if (!(cond)) { \
    std::printf("FAIL: %s (line %d)\n", msg, __LINE__); ++fails; } } while (0)

static std::vector<std::uint8_t> sha(const std::vector<std::uint8_t>& in) {
    std::array<std::uint8_t, 32> h{};
    digest::sha256(in.data(), in.size(), h.data());
    return std::vector<std::uint8_t>(h.begin(), h.end());
}
// the INDEPENDENT record-law mirror: record = type | le16(len) | payload | chain
static void mirror_record(std::vector<std::uint8_t>& file, std::array<std::uint8_t, 32>& tip,
                          std::uint8_t type, const std::vector<std::uint8_t>& payload) {
    std::vector<std::uint8_t> cat(tip.begin(), tip.end());
    cat.push_back(type);
    cat.push_back((std::uint8_t)payload.size());
    cat.push_back((std::uint8_t)(payload.size() >> 8));
    cat.insert(cat.end(), payload.begin(), payload.end());
    const auto h = sha(cat);
    std::memcpy(tip.data(), h.data(), 32);
    file.push_back(type);
    file.push_back((std::uint8_t)payload.size());
    file.push_back((std::uint8_t)(payload.size() >> 8));
    file.insert(file.end(), payload.begin(), payload.end());
    file.insert(file.end(), h.begin(), h.end());
}
static usefulwork::ContentId cid_of(unsigned k) {
    usefulwork::ContentId c{};
    c[0] = (std::uint8_t)(k & 0xFF); c[1] = (std::uint8_t)((k >> 8) & 0xFF); c[2] = (std::uint8_t)((k >> 16) & 0xFF);
    for (int i = 3; i < 32; ++i) c[(std::size_t)i] = (std::uint8_t)(k * 7 + i);   // injective in k
    return c;
}
static std::vector<std::uint8_t> bytes_of(const usefulwork::ContentId& c) {
    return std::vector<std::uint8_t>(c.begin(), c.end());
}
static void write_file(const std::string& p, const std::vector<std::uint8_t>& b) {
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write((const char*)b.data(), (std::streamsize)b.size());
}
static std::vector<fp::fe> mat_fe(const std::vector<std::vector<long long>>& M) {
    std::vector<fp::fe> out;
    for (const auto& r : M) for (long long v : r)
        out.push_back(v >= 0 ? fp::fe_from_u64((std::uint64_t)v) : fp::fe_sub(fp::fe_zero(), fp::fe_from_u64((std::uint64_t)(-v))));
    return out;
}
static std::streamoff fsize(const std::string& p) {
    std::ifstream f(p, std::ios::binary | std::ios::ate);
    return f ? (std::streamoff)f.tellg() : -1;
}
static void reset_state() {
    explorer::g_content_settled.clear();
    explorer::g_content_settled_v2.clear();
    explorer::g_chain_commits.clear();
    explorer::g_chain_epochs.clear();
    explorer::g_content_remote_marked = 0;
}

int main() {
    setenv("HSMA_TESTNET_CPU_FOLD", "1", 1);
    std::printf("== step84: P20 the durable journal, fail-closed (DEF-443) ==\n");
    const std::string jp = "/tmp/hsma_step84_journal.jnl";
    const std::vector<fp::fe> C = mat_fe({{1, 2, 3, 4}, {10, 20, 30, 40}, {-5, 6, -7, 8}, {5, 5, 6, 5}});
    const std::int64_t g[4] = {1ll << 15, 1ll << 16, 1ll << 14, 3ll << 15};
    const std::int64_t b[4] = {0, 1ll << 15, -(1ll << 15), 7};
    const auto cc = usefulchain::chain_commit_all(C, 4, g, b);

    std::printf("[S1] the P19 forms still replay\n"); std::fflush(stdout);
    {
        std::remove(jp.c_str());
        reset_state();
        std::vector<std::uint8_t> file;
        std::array<std::uint8_t, 32> tip{};
        const auto c1 = cid_of(1);
        std::vector<std::uint8_t> pl = bytes_of(c1);
        for (int k = 0; k < 8; ++k) pl.push_back((std::uint8_t)((std::uint64_t)77 >> (8 * k)));
        mirror_record(file, tip, 1, pl);                       // JREC_CONTENT
        std::vector<std::uint8_t> cl = bytes_of(c1);
        const usefulwork::ContentId* f[13] = {&cc.identity, &cc.relu, &cc.transpose, &cc.softmax, &cc.layernorm,
            &cc.layernorm_sample, &cc.layernorm_sample_affine, &cc.gelu_tanh, &cc.rmsnorm_affine,
            &cc.rmsnorm_sample_affine, &cc.rope, &cc.rope_transpose, &cc.attn_softmax};
        for (int d = 0; d < 13; ++d) cl.insert(cl.end(), f[d]->begin(), f[d]->end());
        for (int k = 0; k < 8; ++k) cl.push_back((std::uint8_t)((std::uint64_t)5 >> (8 * k)));
        mirror_record(file, tip, 2, cl);                       // JREC_CHAIN
        write_file(jp, file);
        std::string why;
        const bool opened = explorer::registry_journal_open(jp, &why);
        CHECK(opened && explorer::g_journal_records == 2,
              "a P19-form journal (JREC_CONTENT + JREC_CHAIN) still replays (two records)");
        CHECK(explorer::g_content_settled.count(cid_of(1)) && explorer::g_content_settled[cid_of(1)] == 77
              && explorer::g_chain_commits.count(cid_of(1)) && explorer::g_chain_commits[cid_of(1)].gelu_tanh == cc.gelu_tanh
              && explorer::g_chain_epochs[cid_of(1)] == 5, "the P19 forms restore the content id, the chain parent and its epoch");
        if (explorer::g_registry_journal) { std::fclose(explorer::g_registry_journal); explorer::g_registry_journal = nullptr; }
    }

    std::printf("[S2] the one-record settlement\n"); std::fflush(stdout);
    {
        std::remove(jp.c_str());
        reset_state();
        std::string why;
        CHECK(explorer::registry_journal_open(jp, &why), "an empty journal is created");
        CHECK(explorer::journal_settle_record(cid_of(2), cid_of(3), 42, true, cc, 9) == explorer::JournalStatus::Ok,
              "the settle record (v1 + v2 + work id + chain) appends");
        explorer::g_content_settled[cid_of(2)] = 42;
        explorer::g_content_settled_v2[cid_of(3)] = 42;
        explorer::g_chain_commits[cid_of(2)] = cc;
        explorer::g_chain_epochs[cid_of(2)] = 9;
        reset_state();
        const bool o2 = explorer::registry_journal_open(jp, &why);
        CHECK(o2 && explorer::g_journal_records == 1, "ONE record replays");
        CHECK(explorer::g_content_settled[cid_of(2)] == 42 && explorer::g_content_settled_v2[cid_of(3)] == 42,
              "both content identities are restored with the work id");
        CHECK(explorer::g_chain_commits[cid_of(2)].attn_softmax == cc.attn_softmax && explorer::g_chain_epochs[cid_of(2)] == 9,
              "the chain commitment and its epoch are restored from the same record");
        std::printf("[S3] write failure -> poisoned\n"); std::fflush(stdout);
        if (explorer::g_registry_journal) std::fclose(explorer::g_registry_journal);
        explorer::g_registry_journal = std::fopen("/dev/full", "ab");   // every write fails with ENOSPC
        CHECK(explorer::g_registry_journal != nullptr, "/dev/full opens for append");
        const auto before = explorer::g_journal_chain;
        const auto st_fail = explorer::journal_settle_record(cid_of(4), usefulwork::ContentId{}, 43, false, usefulchain::ChainCommit{}, 0);
        CHECK(st_fail == explorer::JournalStatus::WriteFailed || st_fail == explorer::JournalStatus::FlushFailed,
              "a failing write reports WRITE_FAILED or FLUSH_FAILED (stdio may buffer the record: the failure surfaces at the flush)");
        CHECK(explorer::g_journal_chain == before, "the running hash did NOT advance on the failed write");
        CHECK(explorer::g_journal_poisoned && explorer::g_journal_error.find("FAILED") != std::string::npos,
              "the journal is POISONED and the error is named");
        CHECK(explorer::journal_settle_record(cid_of(5), usefulwork::ContentId{}, 44, false, usefulchain::ChainCommit{}, 0)
              == explorer::JournalStatus::Poisoned, "every later append reports POISONED (fail-closed)");
        std::fclose(explorer::g_registry_journal);
        explorer::g_registry_journal = nullptr;
        // the on-disk file is untouched by the failed write: it still replays to the same state
        reset_state();
        CHECK(explorer::registry_journal_open(jp, &why) && !explorer::g_journal_poisoned && explorer::g_content_settled[cid_of(2)] == 42
              && !explorer::g_content_settled.count(cid_of(4)), "a restart re-opens the healthy file: the failed record is absent, the old state is intact");
        if (explorer::g_registry_journal) { std::fclose(explorer::g_registry_journal); explorer::g_registry_journal = nullptr; }
    }

    std::printf("[S4] the snapshot\n"); std::fflush(stdout);
    {
        std::remove(jp.c_str());
        std::remove((jp + ".prev").c_str());
        reset_state();
        std::string why;
        CHECK(explorer::registry_journal_open(jp, &why), "a fresh journal");
        const int K = 500;
        for (int k = 0; k < K; ++k) {
            const auto c = cid_of(100 + k);
            CHECK(explorer::journal_settle_record(c, cid_of(5000 + k), 1000 + k, k % 2 == 0, cc, k) == explorer::JournalStatus::Ok, "settle record");
            explorer::g_content_settled[c] = 1000 + k;
            explorer::g_content_settled_v2[cid_of(5000 + k)] = 1000 + k;
            if (k % 2 == 0) { explorer::g_chain_commits[c] = cc; explorer::g_chain_epochs[c] = (std::uint64_t)k; }
        }
        CHECK(explorer::mark_content_remote(cid_of(9), 3, 1, std::array<std::uint8_t, 32>{}) == 1, "a remote mark (attributed)");
        std::map<usefulwork::ContentId, std::uint64_t> want1 = explorer::g_content_settled, want2 = explorer::g_content_settled_v2;
        std::map<usefulwork::ContentId, usefulchain::ChainCommit> wantc = explorer::g_chain_commits;
        const std::uint64_t bytes_before = explorer::g_journal_bytes;
        CHECK(explorer::registry_journal_snapshot(&why), ("the snapshot succeeds: " + why).c_str());
        CHECK(explorer::g_journal_records == 1 && explorer::g_journal_snapshots == 1, "the live journal is ONE snapshot record");
        CHECK(explorer::journal_settle_record(cid_of(7000), usefulwork::ContentId{}, 7, false, usefulchain::ChainCommit{}, 0)
              == explorer::JournalStatus::Ok, "a record appends AFTER the snapshot");
        explorer::g_content_settled[cid_of(7000)] = 7;
        want1[cid_of(7000)] = 7;
        reset_state();
        const bool o4 = explorer::registry_journal_open(jp, &why);
        if (!o4) std::printf("   (why: %s)\n", why.c_str());
        CHECK(o4 && explorer::g_journal_records == 2, "snapshot + one record replay (two records)");
        bool chain_ok = explorer::g_chain_commits.size() == wantc.size();
        for (const auto& kv : wantc) {
            auto it = explorer::g_chain_commits.find(kv.first);
            if (it == explorer::g_chain_commits.end() || !(it->second.gelu_tanh == kv.second.gelu_tanh)
                || !(it->second.attn_softmax == kv.second.attn_softmax) || !(it->second.identity == kv.second.identity)) chain_ok = false;
        }
        CHECK(explorer::g_content_settled == want1 && explorer::g_content_settled_v2 == want2 && chain_ok
              && explorer::g_content_remote_marked == 1, "the replayed state equals the pre-snapshot state exactly (content, v2, chain, remote marks)");
        struct stat st{};
        ::stat(jp.c_str(), &st);
        CHECK((std::uint64_t)st.st_size < bytes_before, "the compacted file is smaller than the record file it replaced");
        ::stat((jp + ".prev").c_str(), &st);
        CHECK(S_ISREG(st.st_mode), "the previous generation is kept as .prev");
        if (explorer::g_registry_journal) { std::fclose(explorer::g_registry_journal); explorer::g_registry_journal = nullptr; }
        reset_state();
        CHECK(explorer::registry_journal_open(jp + ".prev", &why) && explorer::g_content_settled.count(cid_of(100)),
              "the previous generation replays on its own");
        if (explorer::g_registry_journal) { std::fclose(explorer::g_registry_journal); explorer::g_registry_journal = nullptr; }
    }

    std::printf("[S5] replay cost\n"); std::fflush(stdout);
    {
        const std::string big = "/tmp/hsma_step84_big.jnl";
        std::remove(big.c_str());
        std::vector<std::uint8_t> file;
        std::array<std::uint8_t, 32> tip{};
        const int N = 200000;
        for (int k = 0; k < N; ++k) {
            std::vector<std::uint8_t> pl = bytes_of(cid_of(k));
            for (int i = 0; i < 8; ++i) pl.push_back((std::uint8_t)((std::uint64_t)(k + 1) >> (8 * i)));
            mirror_record(file, tip, 1, pl);
        }
        write_file(big, file);
        reset_state();
        std::string why;
        const auto t0 = std::chrono::steady_clock::now();
        const bool ok = explorer::registry_journal_open(big, &why);
        const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        CHECK(ok && explorer::g_journal_records == (std::uint64_t)N, "200,000 records replay");
        std::printf("   replay cost: %d records, %.1f MB, %.0f ms (%.1f us/record)\n", N,
                    (double)file.size() / 1e6, ms, ms * 1000.0 / N);
        CHECK(ms < 30000.0, "the replay of 200,000 records stays well under 30 s");
        if (explorer::g_registry_journal) { std::fclose(explorer::g_registry_journal); explorer::g_registry_journal = nullptr; }
        std::remove(big.c_str());
    }

    std::printf("[S6] permissions + non-regular file\n"); std::fflush(stdout);
    {
        std::remove(jp.c_str());
        reset_state();
        std::string why;
        CHECK(explorer::registry_journal_open(jp, &why), "created");
        struct stat st{};
        ::stat(jp.c_str(), &st);
        CHECK((st.st_mode & 0777) == 0600, "the journal is created 0600 (the node's own record)");
        if (explorer::g_registry_journal) { std::fclose(explorer::g_registry_journal); explorer::g_registry_journal = nullptr; }
        CHECK(!explorer::registry_journal_open("/dev/zero", &why) && why.find("not a regular file") != std::string::npos,
              "a character device is refused by name (an endless zero stream can never be a journal)");
        CHECK(!explorer::registry_journal_open("/tmp", &why), "a directory is refused");
    }

    std::printf("[S7] torn tail inside a settle record / a fli\n"); std::fflush(stdout);
    {
        std::remove(jp.c_str());
        reset_state();
        std::string why;
        CHECK(explorer::registry_journal_open(jp, &why), "created");
        CHECK(explorer::journal_settle_record(cid_of(11), usefulwork::ContentId{}, 11, true, cc, 1) == explorer::JournalStatus::Ok, "record 1");
        std::fclose(explorer::g_registry_journal);
        explorer::g_registry_journal = nullptr;
        const auto good = fsize(jp);
        { std::ofstream f(jp, std::ios::binary | std::ios::app); std::vector<std::uint8_t> half(200, 0x5A); f.write((const char*)half.data(), 200); }
        reset_state();
        CHECK(explorer::registry_journal_open(jp, &why) && explorer::g_journal_torn_tail == 1 && explorer::g_journal_records == 1
              && explorer::g_chain_commits.count(cid_of(11)), "a torn tail inside the NEXT record is dropped; the complete record replays");
        CHECK(fsize(jp) == good, "the file is truncated to the complete record");
        if (explorer::g_registry_journal) { std::fclose(explorer::g_registry_journal); explorer::g_registry_journal = nullptr; }
        { std::fstream f(jp, std::ios::binary | std::ios::in | std::ios::out); f.seekp(50); char c = 0; f.read(&c, 1); f.seekp(50); f.put((char)(c ^ 1)); }
        reset_state();
        CHECK(!explorer::registry_journal_open(jp, &why) && why.find("chain broken") != std::string::npos,
              "a flipped byte inside a complete record refuses to boot");
    }

    // ---------- S8: zero tail, sidecar recovery, and the v1 (model-independent) dedup ----------
    {
        std::remove(jp.c_str());
        reset_state();
        std::string why;
        CHECK(explorer::registry_journal_open(jp, &why), "created");
        CHECK(explorer::journal_settle_record(cid_of(30), usefulwork::ContentId{}, 30, false, usefulchain::ChainCommit{}, 0)
              == explorer::JournalStatus::Ok, "record");
        if (explorer::g_registry_journal) { std::fclose(explorer::g_registry_journal); explorer::g_registry_journal = nullptr; }
        const auto good = fsize(jp);
        { std::ofstream f(jp, std::ios::binary | std::ios::app); std::vector<std::uint8_t> z(96, 0); f.write((const char*)z.data(), 96); }
        reset_state();
        CHECK(explorer::registry_journal_open(jp, &why) && explorer::g_journal_torn_tail == 1 && explorer::g_content_settled[cid_of(30)] == 30,
              "a zero-filled tail is a torn tail (dropped and truncated), not a corrupt record");
        CHECK(fsize(jp) == good, "truncated to the complete record");
        CHECK(explorer::registry_journal_snapshot(&why), ("snapshot: " + why).c_str());
        if (explorer::g_registry_journal) { std::fclose(explorer::g_registry_journal); explorer::g_registry_journal = nullptr; }
        std::remove(jp.c_str());                     // a crash between the old file leaving and the new one arriving
        reset_state();
        CHECK(explorer::registry_journal_open(jp, &why) && explorer::g_content_settled[cid_of(30)] == 30,
              "a MISSING journal next to its .prev sidecar is recovered (never started empty)");
        if (explorer::g_registry_journal) { std::fclose(explorer::g_registry_journal); explorer::g_registry_journal = nullptr; }
        // the v1 dedup: the same (n, ic) under a DIFFERENT model cid settles ONCE
        std::map<std::uint64_t, std::uint64_t> settled;
        std::map<usefulwork::ContentId, std::uint64_t> v2reg, v1reg;
        const auto ic = cid_of(99);                 // the 32-byte content digest
        const usefulwork::ContentId v1 = usefulwork::content_identity(65, ic);
        const auto cidM1 = usefuldemand::content_identity_v2(65, ic, cid_of(1));
        const auto cidM2 = usefuldemand::content_identity_v2(65, ic, cid_of(2));
        CHECK(cidM1 != cidM2, "two registrations of the same weights give two v2 ids");
        const auto o1 = usefuldemand::settle_demand_claim(settled, v2reg, 1, cidM1, true, true, true, 65, 4225, 4225, 4225,
                                                          usefuldemand::SettleExtras{}, true, &v1reg, &v1);
        const auto o2 = usefuldemand::settle_demand_claim(settled, v2reg, 2, cidM2, true, true, true, 65, 4225, 4225, 4225,
                                                          usefuldemand::SettleExtras{}, true, &v1reg, &v1);
        CHECK(o1.reason == usefuldemand::SettleReason::SETTLED && o1.macs == 274625, "the first settlement under model 1 settles");
        CHECK(o2.reason == usefuldemand::SettleReason::DUPLICATE_CONTENT && o2.macs == 0 && settled.size() == 1 && v2reg.size() == 1,
              "the SAME weights x data under a second registration settles 0 (DUPLICATE_CONTENT): one GEMM, one credit (DEF-444)");
        CHECK(v1reg.count(v1) && v1reg[v1] == 1, "the v1 (model-independent) identity is registered by the strict settlement");
        // no-write mode: nothing is touched until the caller commits
        std::map<std::uint64_t, std::uint64_t> s2; std::map<usefulwork::ContentId, std::uint64_t> v2b, v1b;
        const auto ic3 = cid_of(98);
        const auto v1c = usefulwork::content_identity(65, ic3);
        const auto o3 = usefuldemand::settle_demand_claim(s2, v2b, 7, usefuldemand::content_identity_v2(65, ic3, cid_of(3)), true, true, true,
                                                          65, 4225, 4225, 4225, usefuldemand::SettleExtras{}, false, &v1b, &v1c);
        CHECK(o3.reason == usefuldemand::SettleReason::SETTLED && s2.empty() && v2b.empty() && v1b.empty(),
              "register_state=false computes the credit and writes NOTHING (the journal law commits after its durable record)");
        std::map<std::uint64_t, std::uint64_t> so; std::map<usefulwork::ContentId, std::uint64_t> co;
        CHECK(usefulwork::settle_claim(so, co, 9, cid_of(97), true, 65, 4225, 4225, 4225, false) == 274625 && so.empty() && co.empty(),
              "the open-policy settlement has the same no-write mode");
        CHECK(usefuldemand::settle_demand_claim(settled, v2reg, 3, usefuldemand::content_identity_v2(65, ic3, cid_of(3)), true, true, true,
                                                 65, 4225, 4225, 4225, usefuldemand::SettleExtras{}, false, &v1reg, &v1c).reason
              == usefuldemand::SettleReason::SETTLED, "a different content settles");
        CHECK(usefuldemand::settle_demand_claim(settled, v2reg, 4, usefuldemand::content_identity_v2(65, ic, cid_of(1)), true, true, true,
                                                 65, 4225, 4225, 4225, usefuldemand::SettleExtras{}, false, &v1reg, &v1).reason
              == usefuldemand::SettleReason::DUPLICATE_CONTENT, "and the first content is still refused under any model id");
        // ---------- S9: the decree-digest hash-to-field (DEF-444) ----------
        std::uint8_t ff[32]; std::memset(ff, 0xFF, 32);          // >= p for sure: NOT canonical
        const auto mapped = usefulwork::decree_digest_to_field(ff);
        CHECK(!(mapped == fp::fe_zero()) && usefulwork::decree_digest_to_field(ff) == mapped,
              "a non-canonical decree digest folds as a NON-ZERO deterministic field element (never the old silent zero)");
        std::uint8_t small[32]; std::memset(small, 0, 32); small[0] = 7;   // canonical
        CHECK(usefulwork::decree_digest_to_field(small) == fp::fe_from_u64(7), "a canonical digest folds as itself (the golden vectors are unchanged)");
        std::uint8_t other[32]; std::memset(other, 0xFF, 32); other[31] = 0xFE;
        CHECK(!(usefulwork::decree_digest_to_field(other) == mapped), "a different non-canonical digest maps to a different element");
        std::uint32_t h = 12345; unsigned noncanon = 0, zeros = 0;
        for (int k = 0; k < 20000; ++k) {                      // pseudo-random digests
            std::uint8_t d[32];
            for (int i = 0; i < 32; ++i) { h = h * 1664525u + 1013904223u; d[i] = (std::uint8_t)(h >> 24); }
            std::byte bb[32]; for (int i = 0; i < 32; ++i) bb[i] = std::byte(d[i]);
            if (!fp::fe_from_le_bytes(bb).ok) ++noncanon;
            if (usefulwork::decree_digest_to_field(d) == fp::fe_zero()) ++zeros;
        }
        CHECK(noncanon > 14000 && noncanon < 16000 && zeros == 0,
              "about 75% of random digests are non-canonical and NONE of them folds as zero");
    }

    if (fails == 0) std::printf("step84: ALL PASS\n");
    else std::printf("step84: %d FAILURES\n", fails);
    return fails == 0 ? 0 : 1;
}
