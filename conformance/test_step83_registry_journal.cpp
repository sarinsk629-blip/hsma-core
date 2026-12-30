// HSMA :: test_step83 - P19: the DURABLE REGISTRY JOURNAL (DEF-440, T2), the
// CONTENT DECREE LAW (DEF-441, T3's propagation layer) and the model-side
// member (DEF-439).
//   [S1] the journal round trip: content settlement, chain commitment and a
//        remote mark are appended; after the registries are cleared (a
//        simulated restart) the replay restores all three and the ONCE-ONLY
//        law refuses the pre-restart content (settle_claim -> 0) — including
//        the content a PEER settled (the remote mark)
//   [S2] a torn tail (an incomplete record) is dropped and the file
//        truncated, loudly; a COMPLETE record with a broken chain REFUSES
//        to open (fail-closed); volatile mode appends nothing
//   [S3] the claim-decree payload: legacy 43 bytes unchanged; the content
//        law appends the 32-byte content id (75 bytes, type still at 42);
//        the parser round-trips and refuses legacy/short/wrong-type payloads
//   [S4] the LIVE demand admission with "model_side": "b" — the registered
//        model on the b-side with the dataset on the a-side is PROVENANCED
//        under the strict policy; "a" with the same bytes is refused (the
//        binding fails), an unknown side is refused by name
#include <hsma/explorer.hpp>
#include <hsma/usefulwork.hpp>
#include <hsma/usefulchain.hpp>
#include <hsma/fe.hpp>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
using namespace hsma;

static int fails = 0;
#define CHECK(cond, msg) do { if (!(cond)) { \
    std::printf("FAIL: %s (line %d)\n", msg, __LINE__); ++fails; } } while (0)

static std::string hex(const std::vector<std::uint8_t>& b) {
    static const char* d = "0123456789abcdef";
    std::string s; for (auto v : b) { s += d[v >> 4]; s += d[v & 15]; } return s;
}
static std::vector<fp::fe> mat_fe(const std::vector<std::vector<long long>>& M) {
    std::vector<fp::fe> out;
    for (const auto& r : M) for (long long v : r)
        out.push_back(v >= 0 ? fp::fe_from_u64((std::uint64_t)v) : fp::fe_sub(fp::fe_zero(), fp::fe_from_u64((std::uint64_t)(-v))));
    return out;
}
static std::string http_call(const std::string& req) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return "SOCKETPAIR FAIL";
    struct timeval tv{.tv_sec = 30, .tv_usec = 0};
    setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    std::thread writer([&sv, &req] {
        std::size_t off = 0;
        while (off < req.size()) {
            const ssize_t w = write(sv[1], req.data() + off, req.size() - off);
            if (w <= 0) break;
            off += (std::size_t)w;
        }
        shutdown(sv[1], SHUT_WR);
    });
    explorer::serve_request(sv[0], explorer::NodeState{});
    std::string resp; char buf[8192]; ssize_t r;
    while ((r = read(sv[1], buf, sizeof(buf))) > 0) resp.append(buf, (std::size_t)r);
    writer.join();
    close(sv[0]); close(sv[1]);
    return resp;
}
static std::string body_of(const std::string& resp) {
    const auto p = resp.find("\r\n\r\n");
    return (p == std::string::npos) ? std::string{} : resp.substr(p + 4);
}
static std::string call(const std::string& req) {
    explorer::g_rate_limit.clear();
    return http_call(req);
}
static std::string post_req(const std::string& path, const std::string& body) {
    return "POST " + path + " HTTP/1.1\r\nHost: t\r\n"
           "Authorization: Bearer hsma_founder_testnet_key\r\n"
           "Content-Type: application/json\r\n"
           "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
}
static std::streamoff fsize(const std::string& p) {
    std::ifstream f(p, std::ios::binary | std::ios::ate);
    return f ? (std::streamoff)f.tellg() : -1;
}

int main() {
    setenv("HSMA_TESTNET_CPU_FOLD", "1", 1);
    std::printf("== step83: P19 durable registry journal (DEF-440) + content decree (DEF-441) + model side (DEF-439) ==\n");

    // ---------- S1: the journal round trip ----------
    const std::string jp = "/tmp/hsma_step83_journal.jnl";
    std::remove(jp.c_str());
    explorer::g_content_settled.clear();
    explorer::g_content_settled_v2.clear();
    explorer::g_chain_commits.clear();
    explorer::g_chain_epochs.clear();
    explorer::g_content_remote_marked = 0;
    const usefulwork::ContentId cid1 = usefulwork::content_identity(65, {1});   // n=65: inside the claim band
    const usefulwork::ContentId cid2 = usefulwork::content_identity(65, {2});
    const std::vector<fp::fe> C = mat_fe({{1, 2, 3, 4}, {10, 20, 30, 40}, {-5, 6, -7, 8}, {5, 5, 6, 5}});
    const std::int64_t g[4] = {1ll << 15, 1ll << 16, 1ll << 14, 3ll << 15};
    const std::int64_t b[4] = {0, 1ll << 15, -(1ll << 15), 7};
    {
        std::string why;
        CHECK(explorer::registry_journal_open(jp, &why), "an empty journal is created");
        explorer::g_content_settled[cid1] = 11;
        CHECK(explorer::journal_settle_record(cid1, usefulwork::ContentId{}, 11, false, usefulchain::ChainCommit{}, 0)
              == explorer::JournalStatus::Ok, "the P20 settle record (content only) appends");
        const auto cc = usefulchain::chain_commit_all(C, 4, g, b);
        explorer::g_chain_commits[cid1] = cc;
        explorer::g_chain_epochs[cid1] = 3;
        CHECK(explorer::journal_settle_record(cid1, usefulwork::ContentId{}, 11, true, cc, 3) == explorer::JournalStatus::Ok,
              "the P20 settle record with the chain commitment appends (ONE record, atomically)");
        std::array<std::uint8_t, 32> rclaim{}; for (int k = 0; k < 32; ++k) rclaim[(std::size_t)k] = (std::uint8_t)(k * 5);
        CHECK(explorer::mark_content_remote(cid2, 5, 2, rclaim) == 1, "a remote mark is NEW the first time (attributed to member 5, epoch 2)");
        CHECK(explorer::mark_content_remote(cid2, 5, 2, rclaim) == 0, "a remote mark is idempotent");
        CHECK(explorer::g_journal_records == 3, "three records were appended (content, chain, remote)");
        // the simulated restart: every in-memory registry is gone
        explorer::g_content_settled.clear();
        explorer::g_chain_commits.clear();
        explorer::g_chain_epochs.clear();
        explorer::g_content_remote_marked = 0;
        why.clear();
        CHECK(explorer::registry_journal_open(jp, &why) && explorer::g_journal_records == 3, "the replay restores three records");
        CHECK(explorer::g_content_settled.count(cid1) && explorer::g_content_settled[cid1] == 11, "the settled content id is restored with its work id");
        CHECK(explorer::g_content_settled.count(cid2) && explorer::g_content_settled[cid2] == explorer::CONTENT_REMOTE, "the settled-elsewhere mark is restored");
        CHECK(explorer::g_content_remote_attr.count(cid2) && explorer::g_content_remote_attr[cid2].member == 5
              && explorer::g_content_remote_attr[cid2].epoch == 2 && explorer::g_content_remote_attr[cid2].claim_id == rclaim,
              "the mark's ATTRIBUTION (member, epoch, decree digest) is restored from the journal (DEF-445)");
        CHECK(explorer::g_chain_commits.count(cid1) && explorer::g_chain_commits[cid1].gelu_tanh == cc.gelu_tanh
              && explorer::g_chain_commits[cid1].rmsnorm_affine == cc.rmsnorm_affine && explorer::g_chain_epochs[cid1] == 3,
              "the chain commitment (all thirteen derivations) and its epoch are restored");
        // THE T2 LAW after restart: the pre-restart content cannot settle again
        std::map<std::uint64_t, std::uint64_t> settled;
        CHECK(usefulwork::settle_claim(settled, explorer::g_content_settled, 77, {1}, true, 65, 4225, 4225, 4225) == 0,
              "settle_claim refuses the pre-restart content after the replay (T2: no second credit)");
        CHECK(usefulwork::settle_claim(settled, explorer::g_content_settled, 78, {2}, true, 65, 4225, 4225, 4225) == 0,
              "settle_claim refuses the content a PEER settled (the remote mark)");
        CHECK(usefulwork::settle_claim(settled, explorer::g_content_settled, 79, {3}, true, 65, 4225, 4225, 4225) > 0,
              "fresh content still settles after the replay (the registry is not over-blocking)");
    }

    // ---------- S2: torn tail / corruption / volatile ----------
    {
        const std::streamoff good = fsize(jp);
        { std::ofstream f(jp, std::ios::binary | std::ios::app); for (int k = 0; k < 10; ++k) f.put((char)0xAB); }
        std::string why;
        CHECK(explorer::registry_journal_open(jp, &why) && explorer::g_journal_torn_tail == 1,
              "an incomplete tail record is dropped on replay (torn write)");
        CHECK(fsize(jp) == good, "the journal is truncated to its last complete record");
        // corrupt a byte inside a COMPLETE record
        {
            std::fstream f(jp, std::ios::binary | std::ios::in | std::ios::out);
            f.seekp(40); char c = 0; f.read(&c, 1); f.seekp(40); f.put((char)(c ^ 0x5A));
        }
        why.clear();
        CHECK(!explorer::registry_journal_open(jp, &why) && why.find("chain broken") != std::string::npos,
              "a broken chain in a complete record REFUSES to open (fail-closed)");
        // volatile mode: no journal handle -> appends are no-ops
        std::remove(jp.c_str());
        if (explorer::g_registry_journal) { std::fclose(explorer::g_registry_journal); explorer::g_registry_journal = nullptr; }
        CHECK(explorer::journal_settle_record(cid1, usefulwork::ContentId{}, 11, false, usefulchain::ChainCommit{}, 0)
              == explorer::JournalStatus::NotOpen, "volatile mode: the settle record is a no-op (NotOpen)");
        CHECK(fsize(jp) < 0, "volatile mode writes nothing");
    }

    // ---------- S3: the claim-decree payload (P20: the BOUND form) ----------
    {
        std::array<std::uint8_t, 32> ic{}; for (int k = 0; k < 32; ++k) ic[(std::size_t)k] = (std::uint8_t)(k + 3);
        std::uint8_t r32[32]; for (int k = 0; k < 32; ++k) r32[k] = (std::uint8_t)(100 + k);
        const std::uint64_t wid = 77; const unsigned n = 65;
        // the claim id as the node computes it: SHA256(wid(8) || n(8) || ic || result32)
        std::vector<std::uint8_t> mat;
        for (int k = 0; k < 8; ++k) mat.push_back((std::uint8_t)(wid >> (8 * k)));
        for (int k = 0; k < 8; ++k) mat.push_back((std::uint8_t)((std::uint64_t)n >> (8 * k)));
        mat.insert(mat.end(), ic.begin(), ic.end());
        mat.insert(mat.end(), r32, r32 + 32);
        std::vector<std::uint8_t> legacy(43, 0x11);
        digest::sha256(mat.data(), mat.size(), legacy.data());
        for (int k = 0; k < 8; ++k) legacy[32 + k] = (std::uint8_t)(wid >> (8 * k));
        legacy[40] = 0; legacy[41] = 65; legacy[42] = 0xC1;
        CHECK(usefulwork::claim_decree_is_legacy(legacy), "the legacy 43-byte claim decree is recognized");
        const auto ext = usefulwork::claim_decree_extend(legacy, cid1, ic, r32);
        CHECK(ext.size() == 139 && ext[42] == 0xC1 && std::memcmp(ext.data(), legacy.data(), 43) == 0,
              "the content law APPENDS cid, ic and the result digest behind the legacy payload (139 bytes, type at 42)");
        usefulwork::ContentId got{}; std::array<std::uint8_t, 32> icg{}; std::uint64_t wg = 0; unsigned ng = 0;
        const auto want_cid = usefulwork::content_identity(65, ic);
        CHECK(usefulwork::claim_decree_content(usefulwork::claim_decree_extend(legacy, want_cid, ic, r32), got, &icg, &wg, &ng)
              && got == want_cid && icg == ic && wg == 77 && ng == 65,
              "a BOUND decree round-trips: the digest covers the carried fields and the content id is the identity of the content");
        CHECK(!usefulwork::claim_decree_content(ext, got), "a decree whose content id does not match its ic is UNBOUND (refused)");
        CHECK(!usefulwork::claim_decree_content(legacy, got), "a legacy payload carries no content id");
        auto bad = ext; bad[42] = 0xC2;
        CHECK(!usefulwork::claim_decree_content(bad, got), "a wrong type byte is refused");
        auto tampered = usefulwork::claim_decree_extend(legacy, want_cid, ic, r32);
        tampered[100] ^= 1;                                  // flip a byte of ic
        CHECK(!usefulwork::claim_decree_content(tampered, got), "a decree with a tampered content field is UNBOUND (the digest no longer covers it)");
        CHECK(!usefulwork::claim_decree_content(std::vector<std::uint8_t>(ext.begin(), ext.begin() + 75), got),
              "the P19 75-byte (unbound) form is no longer accepted as a content decree");
        CHECK(!usefulwork::claim_decree_content(std::vector<std::uint8_t>(ext.begin(), ext.begin() + 100), got),
              "a short content decree is refused");
    }

    // ---------- S4: the live demand admission with model_side ----------
    {
        explorer::g_demand_policy = "strict";
        explorer::g_demand_models.clear();
        explorer::g_demand_datasets.clear();
        const std::vector<fp::fe> W = mat_fe({{1, 2, 3, 4}, {10, 20, 30, 40}, {-5, 6, -7, 8}, {5, 5, 6, 5}});
        const std::vector<fp::fe> D = mat_fe({{9, 8, 7, 6}, {1, 1, 1, 1}, {2, 3, 5, 7}, {0, 0, 0, 1}});
        auto fe_hex = [](const std::vector<fp::fe>& M) {
            std::string h;
            for (const auto& f : M) {
                std::uint8_t bts[32];
                fp::fe_to_le_bytes(f, reinterpret_cast<std::byte*>(bts));
                static const char* d = "0123456789abcdef";
                for (int k = 0; k < 32; ++k) { h += d[bts[k] >> 4]; h += d[bts[k] & 15]; }
            }
            return h;
        };
        const std::string wh = fe_hex(W), dh = fe_hex(D);
        std::string rb = body_of(call(post_req("/register_model", "{\"n\":4,\"weights\":\"" + wh + "\"}")));
        const std::string mcid = rb.substr(rb.find("\"model_cid\":\"") + 13, 64);
        rb = body_of(call(post_req("/register_dataset", "{\"n\":4,\"batches\":[\"" + dh + "\"]}")));
        const std::string dcid = rb.substr(rb.find("\"dataset_cid\":\"") + 15, 64);
        const std::string ok = call(post_req("/submit_gemm", "{\"n\":4,\"a\":\"" + dh + "\",\"b\":\"" + wh
            + "\",\"model_cid\":\"" + mcid + "\",\"model_side\":\"b\",\"dataset_cid\":\"" + dcid + "\",\"batch_index\":0}"));
        CHECK(ok.find("200") != std::string::npos && body_of(ok).find("\"demand_class\":\"provenanced\"") != std::string::npos,
              "model_side b: the model on side b with the dataset on side a is PROVENANCED under strict policy");
        const std::string wrong_side = call(post_req("/submit_gemm", "{\"n\":4,\"a\":\"" + dh + "\",\"b\":\"" + wh
            + "\",\"model_cid\":\"" + mcid + "\",\"model_side\":\"a\",\"dataset_cid\":\"" + dcid + "\",\"batch_index\":0}"));
        CHECK(wrong_side.find("400") != std::string::npos && wrong_side.find("model binding REJECTED") != std::string::npos,
              "model_side a with the same bytes is REFUSED (the binding is over side a there)");
        const std::string bad_side = call(post_req("/submit_gemm", "{\"n\":4,\"a\":\"" + dh + "\",\"b\":\"" + wh
            + "\",\"model_cid\":\"" + mcid + "\",\"model_side\":\"x\",\"dataset_cid\":\"" + dcid + "\",\"batch_index\":0}"));
        CHECK(bad_side.find("400") != std::string::npos && bad_side.find("model_side must be") != std::string::npos,
              "an unknown model_side is refused by name (fail-closed)");
        explorer::g_demand_policy = "open";
    }

    if (fails == 0) std::printf("step83: ALL PASS\n");
    else std::printf("step83: %d FAILURES\n", fails);
    return fails == 0 ? 0 : 1;
}
