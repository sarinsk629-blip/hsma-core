// HSMA :: test_step77 - P14 (DEF-430): the chain-registry BOUNDS law.
//
// The review packet's Q5 named the no-expiry, no-bound registry a memory/DoS
// surface (commitment inflation by junk parents). P14 answers with
// implementation, and THIS test pins every clause of the answer:
//
//   [S1] the eligibility law: a settled claim becomes a chain parent IFF it
//        settled credit (chain_parent_eligible) — 0-credit events never grow
//        the registry.
//   [S2] the admission law: the registry cap and the per-epoch quota refuse
//        LOUDLY (named reasons, /verifier counters); the unbounded P13 law
//        is restored by explicit zeros.
//   [S3] the freshness law: edge_check names WHICH failure — OK /
//        UNKNOWN_PARENT / EXPIRED / MISMATCH — and the retention boundary is
//        exact (an entry exactly retention_epochs old is FRESH, one epoch
//        older is EXPIRED; retention 0 never expires — the raw P13 law).
//   [S4] over the REAL serve_request: an edge against an EXPIRED parent is a
//        hard 400 naming EXPIRED (no work id consumed); the same edge with
//        the entry refreshed inside the window QUEUES — the retention law is
//        fail-closed and loud at the door, not a settlement-time surprise.
//
// ONE process, the REAL serve_request over a socketpair (the step75/76
// harness). Honest scope: node-LOCAL registry (T2/T3 unchanged, owned).
#include <hsma/explorer.hpp>
#include <hsma/usefulwork.hpp>
#include <hsma/usefuldemand.hpp>
#include <hsma/usefulchain.hpp>
#include <hsma/fe.hpp>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>
#include <map>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
using namespace hsma;

static int fails = 0;
#define CHECK(cond, msg) do { if (!(cond)) { \
    std::printf("FAIL: %s (line %d)\n", msg, __LINE__); ++fails; } } while (0)

static std::vector<std::uint8_t> canon(const fp::fe& x) {
    std::vector<std::uint8_t> out(32);
    fp::fe_to_le_bytes(x, reinterpret_cast<std::byte*>(out.data()));
    return out;
}
static std::string hex(const std::vector<std::uint8_t>& b) {
    static const char* d = "0123456789abcdef";
    std::string s; for (auto v : b) { s += d[v >> 4]; s += d[v & 15]; } return s;
}
static std::string hex32(const std::array<std::uint8_t, 32>& b) { return hex(std::vector<std::uint8_t>(b.begin(), b.end())); }
static std::string cid_hex(const usefulwork::ContentId& c) { return hex32(c); }

static std::string http_call(const std::string& req) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return "SOCKETPAIR FAIL";
    {   struct timeval tv{.tv_sec = 30, .tv_usec = 0};
        setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)); }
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
static bool json_field(const std::string& j, const char* key, std::string& out) {
    std::string pat = std::string("\"") + key + "\":";
    const auto p = j.find(pat);
    if (p == std::string::npos) return false;
    std::size_t i = p + pat.size();
    if (i < j.size() && j[i] == '"') {
        const auto e = j.find('"', i + 1);
        if (e == std::string::npos) return false;
        out = j.substr(i + 1, e - i - 1);
        return true;
    }
    const auto e = j.find_first_of(",}", i);
    out = j.substr(i, e - i);
    return true;
}
static std::string post_req(const std::string& path, const std::string& body) {
    return "POST " + path + " HTTP/1.1\r\nHost: t\r\n"
           "Authorization: Bearer hsma_founder_testnet_key\r\n"
           "Content-Type: application/json\r\n"
           "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
}

int main() {
    setenv("HSMA_TESTNET_CPU_FOLD", "1", 1);
    std::printf("== step77: P14 registry bounds (DEF-430: eligibility, cap, quota, retention) ==\n");

    // ---------- S1: the eligibility law ----------
    CHECK(!usefulchain::chain_parent_eligible(0),
          "a 0-credit event is NOT a parent-eligible claim (junk farming kill)");
    CHECK(usefulchain::chain_parent_eligible(1),
          "a 1-MAC settled claim IS parent-eligible");
    CHECK(usefulchain::chain_parent_eligible(274625ull),
          "a full n^3 settled claim IS parent-eligible");

    // ---------- S2: the admission law (cap, quota, the unbounded restore) ----------
    {
        // cap: at size == cap a NEW entry is refused, named
        auto a1 = usefulchain::chain_admission(10, 10, 0, 0);
        CHECK(!a1.write && std::strcmp(a1.refuse_reason, "CHAIN_CAP_REACHED") == 0,
              "at the registry cap the admission refuses LOUDLY (CHAIN_CAP_REACHED)");
        auto a2 = usefulchain::chain_admission(9, 10, 0, 0);
        CHECK(a2.write && a2.refuse_reason == nullptr,
              "below the cap the admission admits");
        // quota: at admitted == quota a NEW entry is refused, named
        auto q1 = usefulchain::chain_admission(0, 0, 4096, 4096);
        CHECK(!q1.write && std::strcmp(q1.refuse_reason, "CHAIN_QUOTA_REACHED") == 0,
              "at the epoch quota the admission refuses LOUDLY (CHAIN_QUOTA_REACHED)");
        auto q2 = usefulchain::chain_admission(0, 0, 4095, 4096);
        CHECK(q2.write, "below the quota the admission admits");
        // the explicit unbounded restore (cap=0 / quota=0 = the raw P13 law)
        auto u = usefulchain::chain_admission(1000000, 0, 1000000, 0);
        CHECK(u.write, "cap=0/quota=0 restores the unbounded P13 law EXPLICITLY");
        // cap checked BEFORE quota (the registry bound is the hard one)
        auto o = usefulchain::chain_admission(10, 10, 4096, 4096);
        CHECK(!o.write && std::strcmp(o.refuse_reason, "CHAIN_CAP_REACHED") == 0,
              "the cap check precedes the quota check");
    }

    // ---------- S3: the freshness law (edge_check statuses) ----------
    {
        const unsigned n = 4;
        std::vector<fp::fe> C4;
        for (unsigned k = 0; k < 16; ++k) {
            // k%3==1 carries a NEGATIVE element so relu(C) != identity(C) —
            // the op-confusion check needs the two derivations to differ
            if (k % 3 == 1) C4.push_back(fp::fe_sub(fp::fe_zero(), fp::fe_from_u64(k + 1)));
            else C4.push_back(fp::fe_from_u64(k + 1));
        }
        std::vector<std::uint8_t> idb, reb;
        usefulchain::apply_op(usefulchain::ChainOp::IDENTITY, C4, n, idb);
        usefulchain::apply_op(usefulchain::ChainOp::RELU, C4, n, reb);
        std::map<usefulwork::ContentId, usefulchain::ChainCommit> reg;
        std::map<usefulwork::ContentId, std::uint64_t> epochs;
        const usefulwork::ContentId pcid = usefulwork::content_identity(n, {7});
        usefulchain::ChainCommit cc{};
        cc.identity = usefulchain::chain_commitment(usefulchain::ChainOp::IDENTITY, n, idb.data(), idb.size());
        cc.relu = usefulchain::chain_commitment(usefulchain::ChainOp::RELU, n, reb.data(), reb.size());
        reg[pcid] = cc;
        epochs[pcid] = 10;   // settled in epoch 10

        usefulchain::ChainRegistryView fresh{reg, epochs, 10, 2};
        CHECK(usefulchain::edge_check(fresh, pcid, usefulchain::ChainOp::IDENTITY, n,
                                      idb.data(), idb.size()) == usefulchain::EdgeStatus::OK,
              "a fresh entry (now == settled) edge-checks OK");
        usefulchain::ChainRegistryView edge{reg, epochs, 12, 2};
        CHECK(usefulchain::edge_check(edge, pcid, usefulchain::ChainOp::IDENTITY, n,
                                      idb.data(), idb.size()) == usefulchain::EdgeStatus::OK,
              "the retention boundary is EXACT: now == settled + retention is FRESH");
        usefulchain::ChainRegistryView stale{reg, epochs, 13, 2};
        CHECK(usefulchain::edge_check(stale, pcid, usefulchain::ChainOp::IDENTITY, n,
                                      idb.data(), idb.size()) == usefulchain::EdgeStatus::EXPIRED,
              "one epoch past the window is EXPIRED");
        usefulchain::ChainRegistryView noret{reg, epochs, 1000000, 0};
        CHECK(usefulchain::edge_check(noret, pcid, usefulchain::ChainOp::IDENTITY, n,
                                      idb.data(), idb.size()) == usefulchain::EdgeStatus::OK,
              "retention 0 NEVER expires (the raw P13 no-expiry law)");
        usefulchain::ChainRegistryView v{reg, epochs, 10, 0};
        usefulwork::ContentId unknown{};
        CHECK(usefulchain::edge_check(v, unknown, usefulchain::ChainOp::IDENTITY, n,
                                      idb.data(), idb.size()) == usefulchain::EdgeStatus::UNKNOWN_PARENT,
              "an unknown parent is UNKNOWN_PARENT (named, fail-closed)");
        auto reb1 = reb; reb1[70] ^= 1;
        CHECK(usefulchain::edge_check(v, pcid, usefulchain::ChainOp::RELU, n,
                                      reb1.data(), reb1.size()) == usefulchain::EdgeStatus::MISMATCH,
              "a broken derivation is MISMATCH (named, fail-closed)");
        CHECK(usefulchain::edge_check(v, pcid, usefulchain::ChainOp::RELU, n,
                                      idb.data(), idb.size()) == usefulchain::EdgeStatus::MISMATCH,
              "op confusion (identity bytes under relu) is MISMATCH");
        CHECK(std::strcmp(usefulchain::edge_status_name(usefulchain::EdgeStatus::EXPIRED), "EXPIRED") == 0
              && std::strcmp(usefulchain::edge_status_name(usefulchain::EdgeStatus::UNKNOWN_PARENT), "UNKNOWN_PARENT") == 0
              && std::strcmp(usefulchain::edge_status_name(usefulchain::EdgeStatus::MISMATCH), "MISMATCH") == 0
              && std::strcmp(usefulchain::edge_status_name(usefulchain::EdgeStatus::OK), "OK") == 0,
              "every edge status has a loud name (never a bare 'no')");
        // the P13 edge_ok signature/law unchanged
        CHECK(usefulchain::edge_ok(reg, pcid, usefulchain::ChainOp::IDENTITY, n, idb.data(), idb.size()),
              "the P13 edge_ok law is UNCHANGED (no expiry)");
    }

    // ---------- S4: over the REAL serve_request ----------
    {
        // reset the law state this test owns
        explorer::g_chain_commits.clear();
        explorer::g_chain_epochs.clear();
        explorer::g_chain_epoch = 100;
        explorer::g_chain_retention_epochs = 2;

        const unsigned n = 4;
        const std::size_t nn = (std::size_t)n * n * 32;
        // the child's field 'a': deterministic bytes
        std::vector<std::uint8_t> a_le(nn);
        for (unsigned k = 0; k < n * n; ++k) {
            const auto b = canon(fp::fe_from_u64(500 + k));
            std::memcpy(a_le.data() + (std::size_t)k * 32, b.data(), 32);
        }
        std::vector<std::uint8_t> b_le(nn, 0);
        // the parent entry: committed over the CHILD's a (identity op) — the
        // edge would re-derive EXACTLY if it were fresh
        const usefulwork::ContentId pcid = usefulwork::content_identity(n, {9});
        usefulchain::ChainCommit cc{};
        cc.identity = usefulchain::chain_commitment(usefulchain::ChainOp::IDENTITY, n, a_le.data(), a_le.size());
        explorer::g_chain_commits[pcid] = cc;
        explorer::g_chain_epochs[pcid] = 97;   // 100 - 97 = 3 > retention 2 -> EXPIRED

        const std::string a_hex = hex(a_le), b_hex = hex(b_le);
        const std::string ph = cid_hex(pcid);
        const std::string body = "{\"n\":4,\"a\":\"" + a_hex + "\",\"b\":\"" + b_hex
            + "\",\"chain_a_parent\":\"" + ph + "\",\"chain_a_op\":\"identity\"}";
        const std::string resp = http_call(post_req("/submit_gemm", body));
        CHECK(resp.find("400") != std::string::npos,
              "an edge against an EXPIRED parent is a hard 400 at the door");
        CHECK(resp.find("EXPIRED") != std::string::npos,
              "the 400 NAMES the status (EXPIRED) — never a bare 'no'");
        CHECK(resp.find("DEF-428") != std::string::npos,
              "the rejection carries the law reference");
        CHECK(resp.find("work_id") == std::string::npos,
              "no work id is consumed by the refusal");

        // refresh the entry INSIDE the window: the same edge now QUEUES
        explorer::g_chain_epochs[pcid] = 100;   // settled this epoch -> fresh
        const std::string resp2 = http_call(post_req("/submit_gemm", body));
        CHECK(resp2.find("200") != std::string::npos,
              "the SAME edge inside the retention window queues (fail-closed, not fail-everything)");
        std::string wid;
        CHECK(json_field(body_of(resp2), "work_id", wid),
              "the queued claim carries its work id");

        // restore the node-default law state (retention 0)
        explorer::g_chain_retention_epochs = 0;
        explorer::g_chain_epoch = 0;
        explorer::g_chain_commits.clear();
        explorer::g_chain_epochs.clear();
    }

    if (fails == 0) std::printf("step77: ALL PASS\n");
    else std::printf("step77: %d FAILURES\n", fails);
    return fails == 0 ? 0 : 1;
}
