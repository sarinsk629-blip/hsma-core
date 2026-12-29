// HSMA :: test_step81 - P18 (DEF-435 / CA-R409): the PER-SAMPLE LayerNorm,
// its model-bound affine form, and the AXIS LAW.
//
// THE FINDING THIS TEST PINS (owned at P18): every earlier committed op acts
// on the ROWS of the verified result, and in the claim convention C = A*B
// (A = weights: features x inputs; B = data: inputs x samples) a row is ONE
// FEATURE ACROSS THE BATCH. The P15/P17 row-wise "layernorm" normalizes each
// feature over the batch — a batch-normalization shape — NOT each sample's
// feature vector. The per-sample op below acts on COLUMNS and is the
// conventional model LayerNorm. CA-R409: every op states its axis.
//
// Fixtures are computed by an independent pure-Python bignum mirror (never
// by the C++ under test):
//   [S1] the AXIS PIN on 3x3 C = [[1,2,3],[4,5,6],[7,8,10]]: columns
//        [1,4,7],[2,5,8],[3,6,10] -> per-sample outs [-37155,0,37155],
//        [-37155,0,37155],[-32178,0,42903]; the ROW-wise op gives
//        [-25382,0,25382],[-25382,0,25382],[-20066,0,40133] — DIFFERENT by
//        construction, so an axis confusion can never pass as a match.
//   [S2] the AFFINE law x_i = floor((2*y_i*g_i + 2^15)/2^16) + b_i with
//        gamma = [2^15, 2^16, 2^14] (1.0, 2.0, 0.5), beta = [0, 2^15, -2^15]:
//        column 0 -> [-37155, 32768, -14190].
//   [S3] the DEGENERATE COLUMN (|s| >= 2^32) emits zeros and the affine
//        stage is SKIPPED for it (it never becomes beta — beta[2] = 7 would
//        otherwise leak into the marker); the other columns are unaffected.
//   [S4] the op names round-trip; H(sample) != H(row) (axis-bound).
//   [S5] chain_commit_all: the affine digest is written IFF gamma/beta are
//        given (zero otherwise — the AFFINE_UNBOUND condition).
//   [S6] the v2 model identity mirror (gamma/beta bound into the cid).
//   [S7] the LIVE registration: v2 cid, v1 cid unchanged, lone gamma -> 400,
//        out-of-domain gamma -> 400, non-canonical -> 400, and the
//        model-registration refusals are REAL 400s (the v1 path answered
//        200 with an error body — the "lying receipt" class, fixed at P18).
//   [S8] the LIVE edge over serve_request: the affine child QUEUES; the
//        affine-free bytes declared affine -> 400 MISMATCH; the row-wise
//        bytes declared per-sample -> 400 MISMATCH (the AXIS probe); the
//        affine op against an affine-free parent -> 400 AFFINE_UNBOUND.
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

static std::string hex(const std::vector<std::uint8_t>& b) {
    static const char* d = "0123456789abcdef";
    std::string s; for (auto v : b) { s += d[v >> 4]; s += d[v & 15]; } return s;
}
static std::string hex32(const std::array<std::uint8_t, 32>& b) { return hex(std::vector<std::uint8_t>(b.begin(), b.end())); }
static std::string cid_hex(const usefulwork::ContentId& c) { return hex32(c); }
// read one canonical LE element as a signed integer (i128)
static __int128 signed_read(const std::uint8_t* p32) {
    const std::array<std::uint64_t, 4> half = usefulchain::half_modulus();
    std::array<std::uint64_t, 4> l{};
    for (int i = 0; i < 4; ++i)
        l[(std::size_t)i] = *reinterpret_cast<const std::uint64_t*>(p32 + (std::size_t)i * 8);
    bool neg = false;
    for (int i = 3; i >= 0; --i) {
        if (l[(std::size_t)i] != half[(std::size_t)i]) { neg = l[(std::size_t)i] > half[(std::size_t)i]; break; }
        if (i == 0) neg = false;
    }
    if (!neg) {
        __int128 v = 0;
        for (int i = 3; i >= 0; --i) v = (v << 64) | l[(std::size_t)i];
        return v;
    }
    std::array<std::uint64_t, 4> Plm{};
    std::uint64_t c = 1ull;
    for (int i = 0; i < 4; ++i) {
        const std::uint64_t hcarry = half[(std::size_t)i] >> 63;
        const std::uint64_t t = (half[(std::size_t)i] << 1) + c;
        const std::uint64_t addcarry = (t < c) ? 1ull : 0ull;
        Plm[(std::size_t)i] = t;
        c = hcarry + addcarry;
    }
    std::array<std::uint64_t, 4> diff{};
    std::uint64_t borrow = 0;
    for (int i = 0; i < 4; ++i) {
        const std::uint64_t bi = Plm[(std::size_t)i];
        const std::uint64_t si = l[(std::size_t)i];
        const std::uint64_t b1 = bi - si;
        diff[(std::size_t)i] = b1 - borrow;
        borrow = (bi < si || (borrow == 1ull && bi == si)) ? 1ull : 0ull;
    }
    __int128 mag = 0;
    for (int i = 3; i >= 0; --i) mag = (mag << 64) | diff[(std::size_t)i];
    return -mag;
}
static __int128 elem(const std::vector<std::uint8_t>& b, std::size_t idx) { return signed_read(b.data() + idx * 32); }
static std::vector<fp::fe> mat_fe(const std::vector<std::vector<long long>>& M) {
    std::vector<fp::fe> out;
    for (const auto& r : M) for (long long v : r)
        out.push_back(v >= 0 ? fp::fe_from_u64((std::uint64_t)v) : fp::fe_sub(fp::fe_zero(), fp::fe_from_u64((std::uint64_t)(-v))));
    return out;
}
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
// the explorer rate-limits 10 requests/minute per key; a conformance run
// makes more calls than that in a second — clear the limiter's counter map
// before every call (the limiter LAW itself is pinned elsewhere)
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

int main() {
    setenv("HSMA_TESTNET_CPU_FOLD", "1", 1);
    std::printf("== step81: P18 per-sample LayerNorm + affine model binding + the axis law (DEF-435/CA-R409) ==\n");

    const std::vector<fp::fe> C3 = mat_fe({{1,2,3},{4,5,6},{7,8,10}});
    std::vector<std::uint8_t> smp, row, aff;
    usefulchain::apply_op(usefulchain::ChainOp::LAYERNORM_SAMPLE, C3, 3, smp);
    usefulchain::apply_op(usefulchain::ChainOp::LAYERNORM, C3, 3, row);
    const std::int64_t g3[3] = {1ll << 15, 1ll << 16, 1ll << 14};
    const std::int64_t b3[3] = {0, 1ll << 15, -(1ll << 15)};
    usefulchain::apply_op_affine(usefulchain::ChainOp::LAYERNORM_SAMPLE_AFFINE, C3, 3, g3, b3, aff);

    // ---------- S1: the AXIS PIN ----------
    {
        // out[k][j] = column j, feature k
        CHECK(elem(smp, 0 * 3 + 0) == -37155 && elem(smp, 1 * 3 + 0) == 0 && elem(smp, 2 * 3 + 0) == 37155
              && elem(smp, 0 * 3 + 1) == -37155 && elem(smp, 2 * 3 + 1) == 37155
              && elem(smp, 0 * 3 + 2) == -32178 && elem(smp, 1 * 3 + 2) == 0 && elem(smp, 2 * 3 + 2) == 42903,
              "per-sample LayerNorm normalizes each COLUMN (sample) — the Python mirror values");
        CHECK(elem(row, 0) == -25382 && elem(row, 1) == 0 && elem(row, 2) == 25382
              && elem(row, 6) == -20066 && elem(row, 8) == 40133,
              "the row-wise op normalizes each ROW (feature over the batch) — the P15 law, unchanged");
        CHECK(smp != row, "AXIS LAW: per-sample (column) bytes != row-wise bytes on a non-symmetric matrix");
        CHECK(hex32(usefulchain::chain_commitment(usefulchain::ChainOp::LAYERNORM_SAMPLE, 3, smp.data(), smp.size()))
              == "c14d3a4fb08cacf335404e58d6d0b11b68822c9a16981a5e8cbc3dba84a32d79",
              "the per-sample commitment matches the Python mirror (domain CHAIN-LAYERNORM-SAMPLE/v1)");
        CHECK(hex32(usefulchain::chain_commitment(usefulchain::ChainOp::LAYERNORM, 3, row.data(), row.size()))
              == "90e36380d63f05c0e4d4ef7bba9de2125bef143c1c70fbc05ebb535973c715a2",
              "the row-wise commitment matches the Python mirror (domain CHAIN-LAYERNORM/v2)");
    }

    // ---------- S2: the affine law ----------
    {
        CHECK(elem(aff, 0 * 3 + 0) == -37155 && elem(aff, 1 * 3 + 0) == 32768 && elem(aff, 2 * 3 + 0) == -14190
              && elem(aff, 0 * 3 + 2) == -32178 && elem(aff, 1 * 3 + 2) == 32768 && elem(aff, 2 * 3 + 2) == -11316,
              "x_i = floor((2*y_i*g_i + 2^15)/2^16) + b_i — gamma [1,2,0.5], beta [0,1,-1] (the Python mirror)");
        CHECK(hex32(usefulchain::chain_commitment(usefulchain::ChainOp::LAYERNORM_SAMPLE_AFFINE, 3, aff.data(), aff.size()))
              == "c0ba034e61341326545eeae0e9c5b5005a51dd00bdb362e821cb2c266bfd3a46",
              "the affine commitment matches the Python mirror (domain CHAIN-LAYERNORM-SAMPLE-AFFINE/v1)");
    }

    // ---------- S3: the degenerate column (affine skipped) ----------
    {
        const long long D32 = 1ll << 32;
        const std::vector<fp::fe> C4 = mat_fe({{5,-3,D32,2},{7,1,4,-8},{-2,9,0,3},{4,-6,5,1}});
        std::vector<std::uint8_t> s4, a4;
        usefulchain::apply_op(usefulchain::ChainOp::LAYERNORM_SAMPLE, C4, 4, s4);
        const std::int64_t g4[4] = {1ll << 15, 1ll << 16, -(1ll << 14), 3ll << 15};
        const std::int64_t b4[4] = {1ll << 20, -(1ll << 20), 7, 13};
        usefulchain::apply_op_affine(usefulchain::ChainOp::LAYERNORM_SAMPLE_AFFINE, C4, 4, g4, b4, a4);
        bool col2_zero = true;
        for (unsigned k = 0; k < 4; ++k) if (elem(s4, k * 4 + 2) != 0) col2_zero = false;
        CHECK(col2_zero, "a DEGENERATE column (|s| >= 2^32) emits zeros in the per-sample op");
        CHECK(elem(s4, 0 * 4 + 0) == 9268 && elem(s4, 1 * 4 + 0) == 27805 && elem(s4, 2 * 4 + 0) == -55609
              && elem(s4, 0 * 4 + 1) == -17178 && elem(s4, 3 * 4 + 1) == -34355
              && elem(s4, 0 * 4 + 3) == 14474 && elem(s4, 3 * 4 + 3) == 7237,
              "the OTHER columns of the same matrix are unaffected (the Python mirror values)");
        bool col2_zero_affine = true;
        for (unsigned k = 0; k < 4; ++k) if (elem(a4, k * 4 + 2) != 0) col2_zero_affine = false;
        CHECK(col2_zero_affine, "the affine stage is SKIPPED for a degenerate column (it never becomes beta)");
        CHECK(elem(a4, 0 * 4 + 0) == 1057844 && elem(a4, 1 * 4 + 0) == -992966 && elem(a4, 3 * 4 + 0) == 13
              && elem(a4, 3 * 4 + 3) == 21724 && elem(a4, 0 * 4 + 3) == 1063050,
              "the affine outputs of the live columns match the Python mirror");
        CHECK(hex32(usefulchain::chain_commitment(usefulchain::ChainOp::LAYERNORM_SAMPLE_AFFINE, 4, a4.data(), a4.size()))
              == "7e725f4d4b782ed5cd7c19d58f271decf31145fac2e148ba72849d907a1b525b"
              && hex32(usefulchain::chain_commitment(usefulchain::ChainOp::LAYERNORM_SAMPLE, 4, s4.data(), s4.size()))
              == "c730ea53183ad1587ff26c460c4a0a5dba9d8ae0c4a24a54a0b793a3bd0e6461",
              "the 4x4 commitments match the Python mirror");
    }

    // ---------- S4: names + axis-bound commitments ----------
    {
        usefulchain::ChainOp o1 = usefulchain::ChainOp::IDENTITY, o2 = usefulchain::ChainOp::IDENTITY;
        CHECK(usefulchain::chain_op_from_name("layernorm_sample", sizeof("layernorm_sample") - 1, o1) && o1 == usefulchain::ChainOp::LAYERNORM_SAMPLE,
              "\"layernorm_sample\" parses as the sixth op");
        CHECK(usefulchain::chain_op_from_name("layernorm_sample_affine", sizeof("layernorm_sample_affine") - 1, o2)
              && o2 == usefulchain::ChainOp::LAYERNORM_SAMPLE_AFFINE, "\"layernorm_sample_affine\" parses as the seventh op");
        CHECK(std::strcmp(usefulchain::chain_op_name(usefulchain::ChainOp::LAYERNORM_SAMPLE), "layernorm_sample") == 0
              && std::strcmp(usefulchain::chain_op_name(usefulchain::ChainOp::LAYERNORM_SAMPLE_AFFINE), "layernorm_sample_affine") == 0,
              "the op names round-trip");
        CHECK(hex32(usefulchain::chain_commitment(usefulchain::ChainOp::LAYERNORM_SAMPLE, 3, smp.data(), smp.size()))
              != hex32(usefulchain::chain_commitment(usefulchain::ChainOp::LAYERNORM, 3, smp.data(), smp.size())),
              "the commitment domain is AXIS-BOUND (the same bytes under the two LN domains never collide)");
    }

    // ---------- S5: chain_commit_all writes the affine digest IFF params ----------
    {
        const auto with = usefulchain::chain_commit_all(C3, 3, g3, b3);
        const auto without = usefulchain::chain_commit_all(C3, 3, nullptr, nullptr);
        const usefulwork::ContentId zero{};
        CHECK(with.layernorm_sample_affine != zero
              && hex32(with.layernorm_sample_affine) == "c0ba034e61341326545eeae0e9c5b5005a51dd00bdb362e821cb2c266bfd3a46",
              "chain_commit_all commits the affine derivation when the model carries gamma/beta");
        CHECK(without.layernorm_sample_affine == zero, "chain_commit_all leaves the affine digest ZERO for an affine-free model (AFFINE_UNBOUND)");
        CHECK(hex32(with.layernorm_sample) == "c14d3a4fb08cacf335404e58d6d0b11b68822c9a16981a5e8cbc3dba84a32d79",
              "chain_commit_all commits the per-sample derivation for every parent");
    }

    // ---------- S6: the v2 model identity mirror ----------
    {
        std::vector<std::uint8_t> a2;
        for (std::uint64_t v : {1ull, 2ull, 3ull, 4ull}) {
            std::uint8_t b[32];
            fp::fe_to_le_bytes(fp::fe_from_u64(v), reinterpret_cast<std::byte*>(b));
            a2.insert(a2.end(), b, b + 32);
        }
        std::vector<std::uint8_t> gm, bt;
        auto push = [&](std::vector<std::uint8_t>& v, __int128 x) {
            std::uint8_t b[32];
            usefulchain::encode_signed_i128(x, b);
            v.insert(v.end(), b, b + 32);
        };
        push(gm, (__int128)1 << 15); push(gm, -((__int128)1 << 14));
        push(bt, 5); push(bt, -((__int128)1 << 20));
        CHECK(hex32(usefuldemand::model_identity_v2(2, a2.data(), a2.size(), gm.data(), gm.size(), bt.data(), bt.size()))
              == "96019a5da2cdf0f34e36935421871a17bf624b4019ff5ec6283e44bb241d9616",
              "model_cid v2 = sha256('HSMA/POUW/MODEL/v2'||le32(n)||a||gamma||beta) — the Python mirror");
        CHECK(hex32(usefuldemand::model_identity(2, a2.data(), a2.size()))
              == "89eef72a8bd60544ebde7bfb6713afdb1dfc7ed8d5f354abf67836dc000be55e",
              "model_cid v1 is UNCHANGED for the same weights (no silent re-identity)");
        CHECK(usefuldemand::affine_domain_ok(1ll << 18, (1ll << 26) - 1)
              && !usefuldemand::affine_domain_ok((1ll << 18) + 1, 0)
              && !usefuldemand::affine_domain_ok(0, 1ll << 26),
              "the certified affine parameter domain: |gamma| <= 2^18, |beta| < 2^26");
    }

    // ---------- S7: the LIVE registration ----------
    {
        const std::string a2_hex = "0100000000000000000000000000000000000000000000000000000000000000"
                                   "0200000000000000000000000000000000000000000000000000000000000000"
                                   "0300000000000000000000000000000000000000000000000000000000000000"
                                   "0400000000000000000000000000000000000000000000000000000000000000";
        const std::string gm_hex = "0080000000000000000000000000000000000000000000000000000000000000"
                                   "01c0ffff20eb468cdda89409fc98462200000000000000000000000000000040";
        const std::string bt_hex = "0500000000000000000000000000000000000000000000000000000000000000"
                                   "0100f0ff20eb468cdda89409fc98462200000000000000000000000000000040";
        const std::string r_v2 = body_of(call(post_req("/register_model",
            "{\"n\":2,\"weights\":\"" + a2_hex + "\",\"gamma\":\"" + gm_hex + "\",\"beta\":\"" + bt_hex + "\"}")));
        CHECK(r_v2.find("96019a5da2cdf0f34e36935421871a17bf624b4019ff5ec6283e44bb241d9616") != std::string::npos
              && r_v2.find("\"affine\":true") != std::string::npos,
              "registering gamma/beta yields the v2 model_cid (the parameters ride the model commitment)");
        const std::string r_v1 = body_of(call(post_req("/register_model", "{\"n\":2,\"weights\":\"" + a2_hex + "\"}")));
        CHECK(r_v1.find("89eef72a8bd60544ebde7bfb6713afdb1dfc7ed8d5f354abf67836dc000be55e") != std::string::npos
              && r_v1.find("\"affine\":false") != std::string::npos,
              "registering the same weights WITHOUT gamma/beta yields the v1 cid (two models, two cids)");
        const std::string lone = call(post_req("/register_model",
            "{\"n\":2,\"weights\":\"" + a2_hex + "\",\"gamma\":\"" + gm_hex + "\"}"));
        CHECK(lone.find("400") != std::string::npos && lone.find("TOGETHER") != std::string::npos,
              "gamma without beta is a REAL 400 (fail-closed)");
        // gamma out of the certified domain: 2^19
        const std::string bad_g = "0000000001000000000000000000000000000000000000000000000000000000"
                                  "0080000000000000000000000000000000000000000000000000000000000000";
        const std::string dom = call(post_req("/register_model",
            "{\"n\":2,\"weights\":\"" + a2_hex + "\",\"gamma\":\"" + bad_g + "\",\"beta\":\"" + bt_hex + "\"}"));
        CHECK(dom.find("400") != std::string::npos && dom.find("certified domain") != std::string::npos,
              "an out-of-domain gamma is a REAL 400 naming the domain");
        // non-canonical element (>= p): all 0xff
        const std::string noncan = std::string(64, 'f') + gm_hex.substr(64);
        const std::string nc = call(post_req("/register_model",
            "{\"n\":2,\"weights\":\"" + a2_hex + "\",\"gamma\":\"" + noncan + "\",\"beta\":\"" + bt_hex + "\"}"));
        CHECK(nc.find("400") != std::string::npos && nc.find("non-canonical") != std::string::npos,
              "a non-canonical gamma element is a REAL 400 (DEC-105)");
        // the lying-receipt fix: the v1 refusals answer 200 with an error body
        const std::string oor = call(post_req("/register_model", "{\"n\":999,\"weights\":\"00\"}"));
        CHECK(oor.find("400") != std::string::npos, "n out of range is a REAL 400 (was 200 + error body)");
        const std::string shortw = call(post_req("/register_model", "{\"n\":2,\"weights\":\"00\"}"));
        CHECK(shortw.find("400") != std::string::npos, "wrong-size weights are a REAL 400 (was 200 + error body)");
        const std::string non = call(post_req("/register_model", "{\"weights\":\"00\"}"));
        CHECK(non.find("400") != std::string::npos, "weights without n is a REAL 400 (was 200 + error body)");
    }

    // ---------- S8: the LIVE edge ----------
    {
        explorer::g_chain_commits.clear();
        explorer::g_chain_epochs.clear();
        explorer::g_chain_epoch = 0;
        explorer::g_chain_retention_epochs = 0;
        const usefulwork::ContentId pcid_aff = usefulwork::content_identity(3, {31});
        const usefulwork::ContentId pcid_free = usefulwork::content_identity(3, {32});
        explorer::g_chain_commits[pcid_aff] = usefulchain::chain_commit_all(C3, 3, g3, b3);
        explorer::g_chain_commits[pcid_free] = usefulchain::chain_commit_all(C3, 3, nullptr, nullptr);
        explorer::g_chain_epochs[pcid_aff] = 0;
        explorer::g_chain_epochs[pcid_free] = 0;
        const std::string a_hex = std::string(3 * 3 * 64, '0');   // a = zeros (any bytes; the edge is on b)
        auto child = [&](const std::string& b_hex, const char* op, const usefulwork::ContentId& parent) {
            return call(post_req("/submit_gemm", "{\"n\":3,\"a\":\"" + a_hex + "\",\"b\":\"" + b_hex
                + "\",\"chain_b_parent\":\"" + cid_hex(parent) + "\",\"chain_b_op\":\"" + op + "\"}"));
        };
        const std::string ok = child(hex(aff), "layernorm_sample_affine", pcid_aff);
        CHECK(ok.find("200") != std::string::npos && ok.find("layernorm_sample_affine") != std::string::npos,
              "the AFFINE per-sample child edge QUEUES against a parent whose model carries gamma/beta");
        const std::string free_ok = child(hex(smp), "layernorm_sample", pcid_free);
        CHECK(free_ok.find("200") != std::string::npos, "the affine-free per-sample child edge QUEUES against an affine-free parent");
        const std::string wrong_stage = child(hex(smp), "layernorm_sample_affine", pcid_aff);
        CHECK(wrong_stage.find("400") != std::string::npos && wrong_stage.find("MISMATCH") != std::string::npos,
              "affine-free bytes declared as the AFFINE op -> 400 MISMATCH (gamma != 1 makes the stages distinct)");
        const std::string axis = child(hex(row), "layernorm_sample", pcid_aff);
        CHECK(axis.find("400") != std::string::npos && axis.find("MISMATCH") != std::string::npos,
              "AXIS CONFUSION: row-wise (batch-axis) bytes declared per-sample -> 400 MISMATCH");
        const std::string unbound = child(hex(aff), "layernorm_sample_affine", pcid_free);
        CHECK(unbound.find("400") != std::string::npos && unbound.find("AFFINE_UNBOUND") != std::string::npos,
              "the affine op against an AFFINE-FREE parent -> 400 AFFINE_UNBOUND (named, fail-closed)");
        CHECK(unbound.find("work_id") == std::string::npos, "no work id is consumed by the AFFINE_UNBOUND refusal");
        explorer::g_chain_commits.clear();
        explorer::g_chain_epochs.clear();
    }


    // ---------- S9: BOUNDARY fixtures from the P18 survey (independent mirror) ----------
    // Inputs computed by the corrected Python mirror (the degenerate test on
    // the INPUTS); the C++ must agree element for element. Includes the row
    // that exposed the mirror bug (large_spread_in_domain: in-domain inputs
    // with |delta| > 2^32 — computed, NOT zeroed) and the 2^32 domain edge.
    {
        struct Fix { const char* name; unsigned n; bool degenerate; std::vector<long long> in, out; };
        const std::vector<Fix> fixes = {
    { "large_spread_in_domain_n4", 4, false, {4294967295ll, 4294967294ll, 4294967293ll, -4294967295ll}, {18919ll, 18919ll, 18919ll, -56756ll} },
    { "spike_pos_K2^32-1_n4", 4, false, {4294967295ll, 0ll, 0ll, 0ll}, {56756ll, -18919ll, -18919ll, -18919ll} },
    { "alternating_max_n4", 4, false, {4294967295ll, -4294967295ll, 4294967295ll, -4294967295ll}, {32768ll, -32768ll, 32768ll, -32768ll} },
    { "domain_edge_pos_2^32_n4", 4, true, {4294967296ll, 4294967294ll, 4294967293ll, -4294967295ll}, {0ll, 0ll, 0ll, 0ll} },
    { "domain_edge_neg_-2^32_n4", 4, true, {4294967295ll, 4294967294ll, 4294967293ll, -4294967296ll}, {0ll, 0ll, 0ll, 0ll} },
    { "n2_symmetric_a1", 2, false, {1ll, -1ll}, {23171ll, -23171ll} },
    { "small_values_5_5_6_5", 4, false, {5ll, 5ll, 6ll, 5ll}, {0ll, 0ll, 29309ll, 0ll} },
    { "random_n5_seed23_0", 5, false, {334845ll, -1396279ll, -1953904ll, 476002ll, 1457498ll}, {14283ll, -30573ll, -45022ll, 17940ll, 43372ll} },
    { "random_n7_seed23_0", 7, false, {1083682ll, 906639ll, -1004092ll, -486564ll, 145810ll, 1632201ll, -1979075ll}, {28785ll, 23890ll, -28943ll, -14633ll, 2852ll, 43952ll, -55903ll} },
    { "random_n65_seed23_0", 65, false, {-242942ll, 1719941ll, -1889392ll, -1208801ll, -1377627ll, 2082395ll, 1436535ll, -1932907ll, 1520802ll, 914327ll, -1614350ll, -372230ll, -1800953ll, 999130ll, -654894ll, -284833ll, 946172ll, 995591ll, 262345ll, 540151ll, -1377946ll, 1879605ll, -607069ll, 1955251ll, 1656343ll, -724904ll, -570181ll, -599451ll, 615827ll, -456275ll, -1138324ll, -1406542ll, -1270001ll, 1477589ll, -1770557ll, 214450ll, 256531ll, 677840ll, -1182409ll, 1003729ll, 322829ll, 459590ll, 1717384ll, -265959ll, 70619ll, -842777ll, -1198504ll, -1095604ll, 2038551ll, -100442ll, 656510ll, -902195ll, -1255372ll, 1115976ll, -694076ll, 1671961ll, -1813792ll, -1628063ll, 1394382ll, 1202774ll, -1901171ll, -733419ll, -204405ll, -1990316ll, -233184ll}, {-4263ll, 48777ll, -48752ll, -30362ll, -34924ll, 58571ll, 41119ll, -49928ll, 43396ll, 27008ll, -41320ll, -7756ll, -46362ll, 29300ll, -15394ll, -5395ll, 27869ll, 29204ll, 9391ll, 16897ll, -34932ll, 53091ll, -14102ll, 55135ll, 47058ll, -17286ll, -13105ll, -13896ll, 18942ll, -10027ll, -28457ll, -35705ll, -32015ll, 42228ll, -45541ll, 8096ll, 9234ll, 20618ll, -29649ll, 29424ll, 11025ll, 14720ll, 48708ll, -4885ll, 4210ll, -20471ll, -30083ll, -27303ll, 57386ll, -412ll, 20041ll, -22077ll, -31620ll, 32457ll, -16453ll, 47480ll, -46709ll, -41691ll, 39980ll, 34802ll, -49071ll, -17516ll, -3222ll, -51479ll, -3999ll} },
    { "random_n65_seed23_1", 65, false, {-447575ll, 1753099ll, 382887ll, -285623ll, -1328303ll, -1228903ll, -673774ll, -95307ll, 25688ll, -1258198ll, 1440756ll, -713614ll, -1998343ll, 1633199ll, 778263ll, 1379582ll, -712308ll, 1364173ll, -1513514ll, -97106ll, 379611ll, 1468914ll, 1338959ll, 409826ll, -1665005ll, 292405ll, -1187439ll, -1884863ll, -929355ll, 692079ll, 1513768ll, -13823ll, -710297ll, -1438014ll, 737188ll, -1143887ll, -125154ll, 1851592ll, 1674323ll, 185542ll, -2064085ll, 739620ll, 1066836ll, -1898789ll, -907117ll, 1273018ll, -389311ll, -1843979ll, -644536ll, 1672050ll, 1447456ll, -1410967ll, 1425801ll, 228698ll, 1930847ll, -606942ll, 400929ll, 129403ll, -1372456ll, -197156ll, -1575305ll, 2078751ll, 1068247ll, -1947397ll, 1735043ll}, {-12051ll, 46816ll, 10164ll, -7718ll, -35609ll, -32951ll, -18101ll, -2628ll, 609ll, -33734ll, 38461ll, -19167ll, -53533ll, 43609ll, 20740ll, 36825ll, -19132ll, 36412ll, -40564ll, -2676ll, 10076ll, 39214ll, 35738ll, 10884ll, -44616ll, 7743ll, -31841ll, -50497ll, -24938ll, 18434ll, 40414ll, -448ll, -19078ll, -38544ll, 19641ll, -30676ll, -3426ll, 49451ll, 44709ll, 4885ll, -55291ll, 19706ll, 28459ll, -50870ll, -24343ll, 33974ll, -10492ll, -49403ll, -17319ll, 44648ll, 38640ll, -37821ll, 38061ll, 6039ll, 51571ll, -16314ll, 10646ll, 3383ll, -36790ll, -5352ll, -42217ll, 55527ll, 28497ll, -52170ll, 46333ll} },
        };
        for (const auto& f : fixes) {
            std::vector<fp::fe> C;
            for (long long v : f.in)
                C.push_back(v >= 0 ? fp::fe_from_u64((std::uint64_t)v) : fp::fe_sub(fp::fe_zero(), fp::fe_from_u64((std::uint64_t)(-v))));
            std::vector<std::uint8_t> ob(f.out.size() * 32);
            const bool wf = usefulchain::layernorm_row_bytes(C, 0, f.n, ob.data());
            bool okk = wf;
            for (std::size_t k = 0; k < f.out.size(); ++k)
                if (elem(ob, k) != (__int128)f.out[k]) okk = false;
            CHECK(okk, f.name);
            CHECK(usefulchain::layernorm_row_degenerate(C, 0, f.n) == f.degenerate, f.name);
        }
    }

    if (fails == 0) std::printf("step81: ALL PASS\n");
    else std::printf("step81: %d FAILURES\n", fails);
    return fails == 0 ? 0 : 1;
}
