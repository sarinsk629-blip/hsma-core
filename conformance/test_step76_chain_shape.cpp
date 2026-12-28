// HSMA :: test_step76 - the P13 CHAIN + SHAPE law conformance (DEF-428/429).
//
// The independent review's P13 milestone directive, each clause owned here:
//   "Make the node itself enforce that layer-2 inputs are derived from the
//    verified layer-1 outputs"                    -> DEF-428 (the chain law)
//   "Remove artificial zero-padding reward
//    inflation through variable-shape claims"     -> DEF-429 (the shape law)
//   "Measure proof-generation cost, proof transport size and verification
//    cost separately"                             -> CA-R403 (ProofMetrics,
//                                                   pinned at the /verifier
//                                                   surface in S4)
//
// This test pins the laws FAIL-CLOSED at every layer:
//
//   [S1] the chain primitives: the half-modulus (the signed-interpretation
//        boundary), relu_fe's three signed edges (positive kept, negative
//        zeroed, the exact half point kept), the three derivation ops over a
//        4x4 fixture with negatives and boundary elements, and the three
//        chain commitments — each against a HARDCODED pure-Python mirror
//        (hashlib one-liners an independent auditor computes).
//   [S2] the zero-row law: a smaller rows_m over a genuinely padded matrix
//        passes; a smaller rows_m over a FULL matrix is refused; m=0 and
//        m>n are refused; the semantic MAC count is m*n*n.
//   [S3] the settlement law: a declared chain edge that does not re-derive
//        settles ZERO named CHAIN_BROKEN; a rows_m claim settles its
//        SEMANTIC m*n*n; the default path is the P11 law BIT-FOR-BIT
//        unchanged; the tail law v1/v2 boundary is exact (v2's floor is
//        65^2 per claim, its ceiling unchanged).
//   [S4] the admissions over the REAL serve_request: a valid chain edge
//        queues (the receipt names it); a broken edge is a hard 400 with NO
//        work id consumed; an unknown parent is a 400; op-without-parent is
//        a 400; rows_m on a padded-law node is a LOUD 400 (never a silent
//        downgrade); a valid rows_m queues with its semantic_macs in the
//        receipt.
//
// ONE process, the REAL serve_request over a socketpair (the step75 harness).
// Honest boundary: node-LOCAL chain registry (restart window T2 / cross-node
// T3 unchanged — the threat model owns them); the claim proof's WIRE size
// rides the epoch fold (P1-13) and is reported as the structural size only.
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
static std::vector<std::uint8_t> unhex(const std::string& h) {
    auto hx = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1; };
    std::vector<std::uint8_t> out;
    for (std::size_t i = 0; i + 1 < h.size(); i += 2)
        out.push_back((std::uint8_t)((hx(h[i]) << 4) | hx(h[i + 1])));
    return out;
}
// deterministic matrices: fe(salt + k) canonical LE, n*n elements
static std::vector<std::uint8_t> mat_bytes(unsigned n, std::uint64_t salt) {
    std::vector<std::uint8_t> out((std::size_t)n * n * 32);
    for (unsigned k = 0; k < n * n; ++k) {
        auto b = canon(fp::fe_from_u64(salt + k));
        std::memcpy(out.data() + (std::size_t)k * 32, b.data(), 32);
    }
    return out;
}

// ---- S4 harness: one HTTP exchange against the REAL serve_request ----
// The writer runs on its OWN thread (the socketpair buffer is smaller than a
// 65x65 submit body — write-then-serve would deadlock; see step75).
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
// the relu KEPT the element (its output is not the zero encoding) — the S1
// fixtures use non-zero positives, so this is exact for them
static bool relu_kept(const fp::fe& r) { return !fp::fe_is_zero(r); }

int main() {
    setenv("HSMA_TESTNET_CPU_FOLD", "1", 1);
    std::printf("== step76: the P13 chain + shape laws (DEF-428/429) ==\n");

    // ---------- S1: the chain primitives + the Python mirrors ----------
    // the 4x4 fixture: k%3==0 -> positive fe(k+1); k%3==1 -> NEGATIVE
    // (canonical p-(k+1)); k%3==2 -> half+k (over the signed boundary).
    const std::array<std::uint64_t, 4> half = usefulchain::half_modulus();
    // the hardcoded Python mirror: (p-1)//2 limbs, LE
    CHECK(half[0] == 14277384507177828352ull && half[1] == 1234914826959606894ull
          && half[2] == 0ull && half[3] == 2305843009213693952ull,
          "half_modulus matches the pure-Python mirror ((p-1)/2 limbs, LE)");

    fp::fe half_fe{};
    {
        std::array<std::uint8_t, 32> hb;
        std::memcpy(hb.data(), half.data(), 32);   // LE host: canonical bytes of half
        auto fb = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(hb.data()));
        CHECK(fb.ok, "half parses as a canonical field element");
        half_fe = fb.value;
    }
    // signed edges of relu_fe
    CHECK(relu_kept(usefulchain::relu_fe(fp::fe_from_u64(5))), "relu keeps a positive element");
    CHECK(!relu_kept(usefulchain::relu_fe(fp::fe_sub(fp::fe_zero(), fp::fe_from_u64(5)))),
          "relu zeroes a negative element (canonical p-5)");
    CHECK(relu_kept(usefulchain::relu_fe(half_fe)), "relu keeps the EXACT half point (signed +half)");
    {
        const fp::fe half_plus = fp::fe_add(half_fe, fp::fe_one());
        CHECK(!relu_kept(usefulchain::relu_fe(half_plus)),
              "relu zeroes half+1 (the first negative encoding)");
    }

    // the fixture matrix + the three ops vs the hardcoded mirrors
    std::vector<fp::fe> C4;
    for (unsigned k = 0; k < 16; ++k) {
        if (k % 3 == 0) C4.push_back(fp::fe_from_u64(k + 1));
        else if (k % 3 == 1) C4.push_back(fp::fe_sub(fp::fe_zero(), fp::fe_from_u64(k + 1)));
        else C4.push_back(fp::fe_add(half_fe, fp::fe_from_u64(k)));
    }
    std::vector<std::uint8_t> idb, reb, trb;
    usefulchain::apply_op(usefulchain::ChainOp::IDENTITY, C4, 4, idb);
    usefulchain::apply_op(usefulchain::ChainOp::RELU, C4, 4, reb);
    usefulchain::apply_op(usefulchain::ChainOp::TRANSPOSE, C4, 4, trb);
    CHECK(hex32(usefulchain::chain_commitment(usefulchain::ChainOp::IDENTITY, 4, idb.data(), idb.size()))
          == "3783546616e36a44989e33bc7964e12e0f45c90a3bbbc914e19cff2c435153ad",
          "identity commitment matches the pure-Python mirror (4x4 fixture)");
    CHECK(hex32(usefulchain::chain_commitment(usefulchain::ChainOp::RELU, 4, reb.data(), reb.size()))
          == "b5567070be2b76816decd2d029ca3364a559316f4562e756dce54fdf56a423ed",
          "relu commitment matches the pure-Python mirror (negatives zeroed)");
    CHECK(hex32(usefulchain::chain_commitment(usefulchain::ChainOp::TRANSPOSE, 4, trb.data(), trb.size()))
          == "9b1d206b80bdd25c0a959d6cd0a389715581bfb8c2117e748b0367f151b5635b",
          "transpose commitment matches the pure-Python mirror");
    // the relu output is canonical-parseable (the ingestion round trip)
    for (std::size_t k = 0; k < reb.size(); k += 32) {
        auto fb = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(reb.data() + k));
        CHECK(fb.ok, "relu bytes are canonical field encodings");
        if (!fb.ok) break;
    }
    // the edge check: registry + hash equality, fail-closed on unknown parent
    {
        std::map<usefulwork::ContentId, usefulchain::ChainCommit> reg;
        usefulwork::ContentId pcid = usefulwork::content_identity(4, {1});
        reg[pcid] = usefulchain::ChainCommit{
            usefulchain::chain_commitment(usefulchain::ChainOp::IDENTITY, 4, idb.data(), idb.size()),
            usefulchain::chain_commitment(usefulchain::ChainOp::RELU, 4, reb.data(), reb.size()),
            usefulchain::chain_commitment(usefulchain::ChainOp::TRANSPOSE, 4, trb.data(), trb.size())};
        CHECK(usefulchain::edge_ok(reg, pcid, usefulchain::ChainOp::RELU, 4, reb.data(), reb.size()),
              "edge_ok accepts the true relu derivation");
        CHECK(usefulchain::edge_ok(reg, pcid, usefulchain::ChainOp::IDENTITY, 4, idb.data(), idb.size()),
              "edge_ok accepts the true identity derivation");
        CHECK(usefulchain::edge_ok(reg, pcid, usefulchain::ChainOp::TRANSPOSE, 4, trb.data(), trb.size()),
              "edge_ok accepts the true transpose derivation");
        auto reb1 = reb; reb1[70] ^= 1;
        CHECK(!usefulchain::edge_ok(reg, pcid, usefulchain::ChainOp::RELU, 4, reb1.data(), reb1.size()),
              "edge_ok rejects a ONE-BIT-broken derivation");
        usefulwork::ContentId unknown{};
        CHECK(!usefulchain::edge_ok(reg, unknown, usefulchain::ChainOp::RELU, 4, reb.data(), reb.size()),
              "edge_ok fails closed on an unknown parent");
        CHECK(!usefulchain::edge_ok(reg, pcid, usefulchain::ChainOp::RELU, 4, idb.data(), idb.size()),
              "edge_ok refuses the identity bytes under the relu op (op confusion)");
    }

    // ---------- S2: the zero-row law (DEF-429) ----------
    const unsigned n65 = 65;
    const std::size_t nn = (std::size_t)n65 * n65 * 32;
    {
        auto a_full = mat_bytes(n65, 21);            // every row non-zero
        auto a_pad = a_full;
        for (std::size_t i = 10 * (std::size_t)n65 * 32; i < nn; ++i) a_pad[i] = 0;  // rows 10..64 zero
        CHECK(usefulchain::zero_rows_ok(a_pad.data(), a_pad.size(), n65, 10),
              "zero-row law accepts a genuinely padded matrix (m=10)");
        CHECK(!usefulchain::zero_rows_ok(a_full.data(), a_full.size(), n65, 10),
              "zero-row law REFUSES a smaller rows_m over a full matrix");
        CHECK(!usefulchain::zero_rows_ok(a_pad.data(), a_pad.size(), n65, 0),
              "rows_m=0 is refused");
        CHECK(!usefulchain::zero_rows_ok(a_pad.data(), a_pad.size(), n65, 66),
              "rows_m>n is refused");
        CHECK(!usefulchain::zero_rows_ok(a_pad.data(), a_pad.size() - 1, n65, 10),
              "a wrong byte length is refused");
        CHECK(usefulchain::semantic_macs(10, 65) == 42250ull,
              "semantic MACs = m*n*n (10x65x65 = 42,250)");
        CHECK(usefulchain::semantic_macs(65, 65) == 274625ull,
              "the full-shape semantic count is the historical n^3");
    }

    // ---------- S3: the settlement law + the tail laws ----------
    {
        std::map<std::uint64_t, std::uint64_t> settled;
        std::map<usefulwork::ContentId, std::uint64_t> content_v2;
        const usefulwork::ContentId cid_a{1}, cid_b{2}, cid_c{3}, cid_d{4}, cid_e{5};
        const std::size_t els = (std::size_t)n65 * n65;   // ELEMENT counts (the shape law)
        // the P11 law BIT-FOR-BIT unchanged (default extras)
        auto o1 = usefuldemand::settle_demand_claim(settled, content_v2, 1, cid_a,
                                                    true, true, true, n65, els, els, els);
        CHECK(o1.reason == usefuldemand::SettleReason::SETTLED && o1.macs == 274625ull,
              "the default path settles the historical n^3 (P11 unchanged)");
        CHECK(usefuldemand::settle_demand_claim(settled, content_v2, 2, cid_a,
              true, true, true, n65, els, els, els).reason
              == usefuldemand::SettleReason::DUPLICATE_CONTENT_V2,
              "the duplicate-content law is unchanged");
        CHECK(usefuldemand::settle_demand_claim(settled, content_v2, 1, cid_b,
              true, true, true, n65, els, els, els).reason
              == usefuldemand::SettleReason::REPLAYED_WORK_ID,
              "the replayed-work-id law is unchanged");
        // DEF-428: a declared edge that does not re-derive settles ZERO, NAMED
        usefuldemand::SettleExtras broken;
        broken.chain_declared = true; broken.chain_ok = false;
        auto o2 = usefuldemand::settle_demand_claim(settled, content_v2, 3, cid_b,
                                                    true, true, true, n65, els, els, els, broken);
        CHECK(o2.reason == usefuldemand::SettleReason::CHAIN_BROKEN && o2.macs == 0,
              "CHAIN_BROKEN: a declared-but-broken chain edge settles 0");
        CHECK(std::string(usefuldemand::settle_reason_name(o2.reason)).find("DEF-428") != std::string::npos,
              "the CHAIN_BROKEN reason names the law");
        // the broken edge does NOT burn the identity: a later honest claim
        // with the SAME cid settles (the chain check is per-claim evidence)
        usefuldemand::SettleExtras good;
        good.chain_declared = true; good.chain_ok = true;
        auto o3 = usefuldemand::settle_demand_claim(settled, content_v2, 4, cid_b,
                                                    true, true, true, n65, els, els, els, good);
        CHECK(o3.reason == usefuldemand::SettleReason::SETTLED && o3.macs == 274625ull,
              "an honest chain-declared claim settles full (the identity survived)");
        CHECK(settled.count(4) == 1 && settled.at(4) == 274625ull,
              "the settled map carries the honest credit for the honest claim");
        // DEF-429: the SEMANTIC credit
        usefuldemand::SettleExtras rows;
        rows.rows_declared = true; rows.rows_ok = true; rows.rows_m = 10;
        auto o4 = usefuldemand::settle_demand_claim(settled, content_v2, 5, cid_c,
                                                    true, true, true, n65, els, els, els, rows);
        CHECK(o4.reason == usefuldemand::SettleReason::SETTLED && o4.macs == 42250ull,
              "a rows_m=10 claim settles its SEMANTIC 42,250 MACs");
        usefuldemand::SettleExtras rows_bad;
        rows_bad.rows_declared = true; rows_bad.rows_ok = false; rows_bad.rows_m = 10;
        auto o5 = usefuldemand::settle_demand_claim(settled, content_v2, 6, cid_d,
                                                    true, true, true, n65, els, els, els, rows_bad);
        CHECK(o5.reason == usefuldemand::SettleReason::SHAPE_REFUSED && o5.macs == 0,
              "a rows claim whose zero-row law fails re-derivation settles 0");
        // the tail laws: v1 floor 65^3, v2 floor 65^2, ceiling unchanged
        const std::uint64_t full = 274625ull, one_row = 4225ull, hi = 16777216ull;
        CHECK(usefulwork::tail_law_ok(full, 1), "tail v1 accepts the 65^3 floor");
        CHECK(!usefulwork::tail_law_ok(one_row, 1), "tail v1 rejects a 1-row claim");
        CHECK(usefulwork::tail_law_ok_v2(one_row, 1), "tail v2 ACCEPTS the 65^2 semantic floor");
        CHECK(!usefulwork::tail_law_ok_v2(one_row - 1, 1), "tail v2 still rejects below the floor");
        CHECK(!usefulwork::tail_law_ok_v2(hi + 1, 1), "tail v2 ceiling unchanged");
        CHECK(usefulwork::tail_law_ok_v2(2 * one_row, 2) && !usefulwork::tail_law_ok(2 * one_row, 2),
              "an epoch of two semantic claims passes v2, fails v1 (the migration boundary)");
        CHECK(!usefulwork::tail_law_ok_v2(0, 1), "tail v2 rejects a zero weight with claims");
    }

    // ---------- S4: the admissions over the REAL serve_request ----------
    explorer::g_demand_policy = "open";    // the chain/shape laws are policy-independent
    explorer::g_shape_law = "exact";
    {
        // the parent fixture: a REAL 65x65 result matrix (positives, negatives,
        // boundary) whose commitments a settled parent would have written
        std::vector<fp::fe> C65;
        C65.reserve((std::size_t)n65 * n65);
        for (unsigned k = 0; k < n65 * n65; ++k) {
            if (k % 3 == 0) C65.push_back(fp::fe_from_u64(k + 1));
            else if (k % 3 == 1) C65.push_back(fp::fe_sub(fp::fe_zero(), fp::fe_from_u64(k + 1)));
            else C65.push_back(fp::fe_add(half_fe, fp::fe_from_u64(k % 1000)));
        }
        std::vector<std::uint8_t> relub, trb, idb;
        usefulchain::apply_op(usefulchain::ChainOp::RELU, C65, n65, relub);
        usefulchain::apply_op(usefulchain::ChainOp::TRANSPOSE, C65, n65, trb);
        usefulchain::apply_op(usefulchain::ChainOp::IDENTITY, C65, n65, idb);
        usefulwork::ContentId pcid = usefulwork::content_identity(n65, {7});
        {   std::lock_guard<std::mutex> lk(explorer::g_chain_mutex);
            explorer::g_chain_commits[pcid] = usefulchain::ChainCommit{
                usefulchain::chain_commitment(usefulchain::ChainOp::IDENTITY, n65, idb.data(), idb.size()),
                usefulchain::chain_commitment(usefulchain::ChainOp::RELU, n65, relub.data(), relub.size()),
                usefulchain::chain_commitment(usefulchain::ChainOp::TRANSPOSE, n65, trb.data(), trb.size())};
        }
        const std::string pcid_hex = hex32(pcid);
        const auto a_full = mat_bytes(n65, 31);
        auto a_pad = a_full;
        for (std::size_t i = 10 * (std::size_t)n65 * 32; i < a_pad.size(); ++i) a_pad[i] = 0;

        auto submit = [&](const std::string& extra) {
            std::string body = std::string("{\"n\":65,\"a\":\"") + hex(a_full)
                + "\",\"b\":\"" + hex(relub) + "\"" + extra + "}";
            return http_call(post_req("/submit_gemm", body));
        };
        auto consumed = [&] { return explorer::g_next_work_id.load(); };

        // S4.1: a VALID chain_b edge queues; the receipt names the edge
        std::uint64_t before = consumed();
        auto r1 = submit(",\"chain_b_parent\":\"" + pcid_hex + "\",\"chain_b_op\":\"relu\"");
        CHECK(r1.find("200 OK") != std::string::npos, "a valid chain_b edge queues");
        const std::string rb1 = body_of(r1);
        CHECK(rb1.find("\"chain_edges\"") != std::string::npos
              && rb1.find("\"op\":\"relu\"") != std::string::npos,
              "the submit receipt names the chain edge (relu)");
        CHECK(consumed() == before + 1, "a valid edge consumes exactly one work id");

        // S4.2: a ONE-BYTE-broken edge is a hard 400, NO work id consumed
        before = consumed();
        auto relub1 = relub; relub1[77] ^= 1;
        {   std::string body = std::string("{\"n\":65,\"a\":\"") + hex(a_full)
                + "\",\"b\":\"" + hex(relub1) + "\",\"chain_b_parent\":\"" + pcid_hex
                + "\",\"chain_b_op\":\"relu\"}";
            auto r = http_call(post_req("/submit_gemm", body));
            CHECK(r.find("400 Bad Request") != std::string::npos, "a broken chain_b edge is a hard 400");
            CHECK(r.find("chain_b") != std::string::npos, "the 400 NAMES the broken edge");
        }
        CHECK(consumed() == before, "a broken edge consumes NO work id");

        // S4.3: an unknown parent fails closed
        before = consumed();
        {   std::string body = std::string("{\"n\":65,\"a\":\"") + hex(a_full)
                + "\",\"b\":\"" + hex(relub) + "\",\"chain_b_parent\":\""
                + std::string(64, '0') + "\",\"chain_b_op\":\"relu\"}";
            auto r = http_call(post_req("/submit_gemm", body));
            CHECK(r.find("400 Bad Request") != std::string::npos, "an unknown parent is a 400");
        }
        CHECK(consumed() == before, "an unknown parent consumes NO work id");

        // S4.4: op-without-parent is malformed
        {   std::string body = std::string("{\"n\":65,\"a\":\"") + hex(a_full)
                + "\",\"b\":\"" + hex(relub) + "\",\"chain_b_op\":\"relu\"}";
            auto r = http_call(post_req("/submit_gemm", body));
            CHECK(r.find("400 Bad Request") != std::string::npos,
                  "chain_b_op without chain_b_parent is a 400");
        }

        // S4.5: a valid chain_a edge (the transpose derivation) queues
        before = consumed();
        {   std::string body = std::string("{\"n\":65,\"a\":\"") + hex(trb)
                + "\",\"b\":\"" + hex(relub) + "\",\"chain_a_parent\":\"" + pcid_hex
                + "\",\"chain_a_op\":\"transpose\",\"chain_b_parent\":\"" + pcid_hex
                + "\",\"chain_b_op\":\"relu\"}";
            auto r = http_call(post_req("/submit_gemm", body));
            CHECK(r.find("200 OK") != std::string::npos,
                  "a two-edge claim (transpose a-side, relu b-side) queues");
            CHECK(r.find("transpose") != std::string::npos, "the receipt names the transpose edge");
        }
        CHECK(consumed() == before + 1, "the two-edge claim consumes one work id");

        // S4.6: rows_m under the PADDED law is a LOUD 400 (never a downgrade)
        explorer::g_shape_law = "padded";
        before = consumed();
        {   std::string body = std::string("{\"n\":65,\"a\":\"") + hex(a_pad)
                + "\",\"b\":\"" + hex(relub) + "\",\"rows_m\":10}";
            auto r = http_call(post_req("/submit_gemm", body));
            CHECK(r.find("400 Bad Request") != std::string::npos,
                  "rows_m on a padded-law node is a loud 400");
            CHECK(r.find("padded") != std::string::npos, "the 400 names the padded law");
        }
        CHECK(consumed() == before, "the padded-law refusal consumes NO work id");
        explorer::g_shape_law = "exact";

        // S4.7: a valid rows_m claim queues with its semantic_macs in the receipt
        before = consumed();
        {   std::string body = std::string("{\"n\":65,\"a\":\"") + hex(a_pad)
                + "\",\"b\":\"" + hex(relub) + "\",\"rows_m\":10}";
            auto r = http_call(post_req("/submit_gemm", body));
            CHECK(r.find("200 OK") != std::string::npos, "a valid rows_m claim queues");
            std::string sm;
            CHECK(json_field(body_of(r), "semantic_macs", sm) && sm == "42250",
                  "the receipt carries semantic_macs=42250");
            std::string rm;
            CHECK(json_field(body_of(r), "rows_m", rm) && rm == "10",
                  "the receipt carries rows_m=10");
        }
        CHECK(consumed() == before + 1, "the rows_m claim consumes one work id");

        // S4.8: a smaller rows_m over a FULL matrix is a 400 (the inflation kill)
        before = consumed();
        {   std::string body = std::string("{\"n\":65,\"a\":\"") + hex(a_full)
                + "\",\"b\":\"" + hex(relub) + "\",\"rows_m\":10}";
            auto r = http_call(post_req("/submit_gemm", body));
            CHECK(r.find("400 Bad Request") != std::string::npos,
                  "rows_m=10 over a full matrix is a 400 (the inflation kill)");
            CHECK(r.find("zero-row") != std::string::npos, "the 400 names the zero-row law");
        }
        CHECK(consumed() == before, "the inflation attempt consumes NO work id");

        // S4.9: rows_m=0 and rows_m=66 are refused
        for (const char* rm : {"0", "66"}) {
            std::string body = std::string("{\"n\":65,\"a\":\"") + hex(a_pad)
                + "\",\"b\":\"" + hex(relub) + "\",\"rows_m\":" + rm + "}";
            auto r = http_call(post_req("/submit_gemm", body));
            CHECK(r.find("400 Bad Request") != std::string::npos,
                  "rows_m out of [1, n] is a 400");
        }

        // S4.10: /verifier carries the P13 receipt block
        auto rv = http_call("GET /verifier HTTP/1.1\r\nHost: t\r\n\r\n");
        CHECK(rv.find("\"chain\"") != std::string::npos && rv.find("DEF-428") != std::string::npos,
              "/verifier carries the DEF-428 chain block");
        CHECK(rv.find("DEF-429") != std::string::npos, "/verifier carries the DEF-429 shape block");
        CHECK(rv.find("proof_metrics") != std::string::npos
              && rv.find("proof_struct_bytes") != std::string::npos,
              "/verifier carries the separated proof metrics (CA-R403)");
    }

    std::printf("== step76 %s ==\n", fails ? "FAILED" : "ALL PASS");
    return fails ? 1 : 0;
}
