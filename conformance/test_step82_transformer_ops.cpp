// HSMA :: test_step82 - P19 (DEF-438): the CERTIFIED TRANSFORMER OPS —
// tanh-GELU, RMSNorm (both axes, affine) and rotary embedding, plus the
// attention-residual op. Every fixture is computed by an independent
// pure-Python mirror of the written law (never by the C++ under test):
//   [S1] gelu_tanh: s=0 -> 0; 32768 (x=1) -> 27564; -32768 -> -5204;
//        16384 -> 11328; -16384 -> -5056; 65536 -> 64048; 1000 -> 512;
//        -1000 -> -488; 2^20 -> 2^20 (x=32: gelu ~ x); -2^20 -> 0;
//        |s| >= 2^28 -> 0 (the DEGENERATE marker)
//   [S2] rmsnorm_affine row-wise: [1,2,3,4] -> [11239,22479,33718,44957];
//        [3,-3,3,-3] -> [31086,-31086,31086,-31086]; the affine stage with
//        gamma [1,2,0.5,3], beta [2^20,-2^20,7,13] -> [1059815,-1003618,
//        16866,134884]; [5,5,6,5] -> [30556,30556,36668,30556]
//   [S3] rmsnorm_sample_affine acts on COLUMNS (the axis pin)
//   [S4] rope: row t rotates pair i by (COS[t][i], SIN[t][i]); the n=4
//        fixtures; the certified table's SHA256 over le32 values =
//        cefa2e7b7e8db4800f2634bf6d56d3fa64c7eda0a32ced38c41dedd8fb015f83;
//        rope_transpose == transpose(rope)
//   [S5] attn_softmax: softmax(floor(S/2^32)) + I on a 3x3 fixture
//   [S6] chain_commit_all commits all thirteen derivations; every op's own
//        bytes pass edge_check; a wrong op on the same bytes fails
//   [S7] the op names round-trip; the live edge queues a gelu child and
//        refuses rope-where-gelu (MISMATCH) and rmsnorm_affine against an
//        affine-free parent (AFFINE_UNBOUND)
#include <hsma/explorer.hpp>
#include <hsma/usefulwork.hpp>
#include <hsma/usefulchain.hpp>
#include <hsma/fe.hpp>
#include <cstdio>
#include <cstring>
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
static std::string cid_hex(const usefulwork::ContentId& c) {
    return hex(std::vector<std::uint8_t>(c.begin(), c.end()));
}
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

int main() {
    setenv("HSMA_TESTNET_CPU_FOLD", "1", 1);
    std::printf("== step82: P19 certified transformer ops — tanh-GELU, RMSNorm, RoPE, softmax+I (DEF-438) ==\n");

    // ---------- S1: tanh-GELU ----------
    {
        const std::vector<std::vector<long long>> G = {{0, 32768, -32768, 16384, -16384, 65536, 1000, -1000, 1ll << 20, -(1ll << 20), 1ll << 28}};
        const std::vector<fp::fe> C = mat_fe(G);
        std::vector<std::uint8_t> out;
        usefulchain::apply_op(usefulchain::ChainOp::GELU_TANH, C, 11, out);
        const long long expect[11] = {0, 27564, -5204, 11328, -5056, 64048, 512, -488, 1ll << 20, 0, 0};
        bool ok = true;
        for (int k = 0; k < 11; ++k) if (elem(out, (std::size_t)k) != expect[k]) ok = false;
        CHECK(ok, "gelu_tanh matches the independent integer-law mirror (x=1 -> 27564, x=-1 -> -5204, ...) and |s|>=2^28 -> 0");
        CHECK(usefulchain::gelu_tanh_int(32768) == 27564, "the law function is directly pinned at x = 1");
    }

    // ---------- S2/S3: RMSNorm row-wise + affine + the axis pin ----------
    {
        const std::vector<fp::fe> C = mat_fe({{1, 2, 3, 4}, {0, 0, 0, 0}, {0, 0, 0, 0}, {0, 0, 0, 0}});   // full 4x4: row 0 is the fixture
        std::vector<std::uint8_t> out;
        usefulchain::apply_op(usefulchain::ChainOp::RMSNORM_AFFINE, C, 4, out);
        CHECK(elem(out, 0) == 11239 && elem(out, 1) == 22479 && elem(out, 2) == 33718 && elem(out, 3) == 44957,
              "rmsnorm_affine row-wise [1,2,3,4] -> [11239,22479,33718,44957] (the Python mirror)");
        const std::int64_t g[4] = {1ll << 15, 1ll << 16, 1ll << 14, 3ll << 15};
        const std::int64_t b[4] = {1ll << 20, -(1ll << 20), 7, 13};
        usefulchain::apply_op_affine(usefulchain::ChainOp::RMSNORM_AFFINE, C, 4, g, b, out);
        CHECK(elem(out, 0) == 1059815 && elem(out, 1) == -1003618 && elem(out, 2) == 16866 && elem(out, 3) == 134884,
              "the affine stage x_i = round(y_i*gamma_i/2^15) + beta_i (gamma [1,2,0.5,3], beta [2^20,-2^20,7,13])");
        const std::vector<fp::fe> C2 = mat_fe({{3, -3, 3, -3}, {0, 0, 0, 0}, {0, 0, 0, 0}, {0, 0, 0, 0}});
        usefulchain::apply_op(usefulchain::ChainOp::RMSNORM_AFFINE, C2, 4, out);
        CHECK(elem(out, 0) == 31086 && elem(out, 1) == -31086, "rmsnorm [3,-3,3,-3] -> [31086,-31086,...] (the Python mirror)");
        const std::vector<fp::fe> C3 = mat_fe({{5, 5, 6, 5}, {0, 0, 0, 0}, {0, 0, 0, 0}, {0, 0, 0, 0}});
        usefulchain::apply_op(usefulchain::ChainOp::RMSNORM_AFFINE, C3, 4, out);
        CHECK(elem(out, 0) == 30556 && elem(out, 2) == 36668, "rmsnorm [5,5,6,5] -> [30556,30556,36668,30556]");
        // the axis pin: a matrix whose row 0 and column 0 differ
        const std::vector<fp::fe> M = mat_fe({{1, 2, 3, 4}, {10, 20, 30, 40}, {0, 0, 0, 0}, {5, 5, 6, 5}});
        std::vector<std::uint8_t> rowsb, colsb;
        usefulchain::apply_op(usefulchain::ChainOp::RMSNORM_AFFINE, M, 4, rowsb);
        usefulchain::apply_op(usefulchain::ChainOp::RMSNORM_SAMPLE_AFFINE, M, 4, colsb);
        CHECK(elem(rowsb, 0) == 11239 && elem(rowsb, 1) == 22479, "row-wise RMSNorm normalizes ROW 0 = [1,2,3,4]");
        // column 0 = [1,10,0,5]: SS = 126, den = 130 — the Python mirror values
        CHECK(elem(colsb, 0) == 5748 && elem(colsb, 1 * 4 + 0) == 57479 && elem(colsb, 2 * 4 + 0) == 0
              && elem(colsb, 3 * 4 + 0) == 28739 && elem(colsb, 0) != elem(rowsb, 0),
              "rmsnorm_sample_affine normalizes COLUMN 0 = [1,10,0,5] -> [5748,57479,0,28739] (the AXIS pin)");
    }

    // ---------- S4: rotary embedding ----------
    {
        const std::vector<fp::fe> C = mat_fe({{1000, 2000, 3000, 4000}, {-5000, 250, 0, -1}, {32768, -32768, 12345, 6789}, {7, 7, 7, 7}});
        std::vector<std::uint8_t> out, outT;
        usefulchain::apply_op(usefulchain::ChainOp::ROPE, C, 4, out);
        const long long e[4][4] = {{1000, 2000, 3000, 4000}, {-2912, -4072, 1, -1}, {16160, 43432, -5896, 12795}, {-8, -6, -10, 1}};
        bool ok = true;
        for (int t = 0; t < 4; ++t) for (int i = 0; i < 4; ++i)
            if (elem(out, (std::size_t)(t * 4 + i)) != e[t][i]) ok = false;
        CHECK(ok, "rope rotates pair i of token t by (COS[t][i], SIN[t][i]) — the Python mirror fixtures");
        usefulchain::apply_op(usefulchain::ChainOp::ROPE_TRANSPOSE, C, 4, outT);
        bool tr = true;
        for (int t = 0; t < 4; ++t) for (int i = 0; i < 4; ++i)
            if (elem(outT, (std::size_t)(i * 4 + t)) != elem(out, (std::size_t)(t * 4 + i))) tr = false;
        CHECK(tr, "rope_transpose == transpose(rope(C))");
        // the certified table's SHA256 over the le32 values (COS then SIN)
        std::vector<std::uint8_t> tb;
        for (const auto* tab : {&usefulchain::CERT_ROPE_COS, &usefulchain::CERT_ROPE_SIN})
            for (std::int32_t v : *tab) {
                const std::uint32_t u = (std::uint32_t)v;
                for (int k = 0; k < 4; ++k) tb.push_back((std::uint8_t)(u >> (8 * k)));
            }
        std::array<std::uint8_t, 32> th{};
        digest::sha256(tb.data(), tb.size(), th.data());
        CHECK(hex(std::vector<std::uint8_t>(th.begin(), th.end())) ==
              "cefa2e7b7e8db4800f2634bf6d56d3fa64c7eda0a32ced38c41dedd8fb015f83",
              "the CERT_ROPE tables hash to the generator's SHA256 (65 x 32 cos + sin, scale 2^15)");
        CHECK(usefulchain::CERT_ROPE_COS[0] == 32768 && usefulchain::CERT_ROPE_SIN[0] == 0
              && usefulchain::CERT_ROPE_COS[1 * 32 + 0] == 17705 && usefulchain::CERT_ROPE_SIN[1 * 32 + 0] == 27573,
              "spot values: position 0 is the identity rotation; position 1 pair 0 = (17705, 27573)");
    }

    // ---------- S5: softmax + I ----------
    {
        const std::vector<fp::fe> C = mat_fe({{1ll << 32, 2ll << 32, 3ll << 32}, {3ll << 32, 1ll << 32, 2ll << 32}, {5, 7, 9}});   // scores at scale 2^32
        std::vector<std::uint8_t> out;
        usefulchain::apply_op(usefulchain::ChainOp::ATTN_SOFTMAX, C, 3, out);
        CHECK(elem(out, 0) == 35718 && elem(out, 1) == 8019 && elem(out, 2) == 21799
              && elem(out, 4) == 35718 && elem(out, 8) == 43691 && elem(out, 6) == 10923,
              "attn_softmax = softmax(floor(S/2^32)) + I (the Python mirror; sub-scale scores give a uniform row + I)");
    }

    // ---------- S6: every derivation commits and re-derives ----------
    {
        const std::vector<fp::fe> C = mat_fe({{1, 2, 3, 4}, {10, 20, 30, 40}, {-5, 6, -7, 8}, {5, 5, 6, 5}});
        const std::int64_t g[4] = {1ll << 15, 1ll << 16, 1ll << 14, 3ll << 15};
        const std::int64_t b[4] = {0, 1ll << 15, -(1ll << 15), 7};
        const auto cc = usefulchain::chain_commit_all(C, 4, g, b);
        const usefulwork::ContentId zero{};
        CHECK(cc.gelu_tanh != zero && cc.rmsnorm_affine != zero && cc.rmsnorm_sample_affine != zero
              && cc.rope != zero && cc.rope_transpose != zero && cc.attn_softmax != zero,
              "chain_commit_all commits every transformer derivation when the model carries gamma/beta");
        const auto cc_free = usefulchain::chain_commit_all(C, 4, nullptr, nullptr);
        CHECK(cc_free.rmsnorm_affine == zero && cc_free.rmsnorm_sample_affine == zero
              && cc_free.gelu_tanh != zero && cc_free.rope != zero,
              "an affine-free model commits the parameter-free ops and leaves the RMSNorm digests zero (AFFINE_UNBOUND)");
        std::map<usefulwork::ContentId, usefulchain::ChainCommit> reg;
        reg[usefulwork::content_identity(4, {7})] = cc;
        const auto pid = usefulwork::content_identity(4, {7});
        struct Case { usefulchain::ChainOp op; bool affine; const char* name; } cases[] = {
            {usefulchain::ChainOp::GELU_TANH, false, "gelu_tanh"},
            {usefulchain::ChainOp::RMSNORM_AFFINE, true, "rmsnorm_affine"},
            {usefulchain::ChainOp::RMSNORM_SAMPLE_AFFINE, true, "rmsnorm_sample_affine"},
            {usefulchain::ChainOp::ROPE, false, "rope"},
            {usefulchain::ChainOp::ROPE_TRANSPOSE, false, "rope_transpose"},
            {usefulchain::ChainOp::ATTN_SOFTMAX, false, "attn_softmax"}};
        for (const auto& c : cases) {
            std::vector<std::uint8_t> ob;
            if (c.affine) usefulchain::apply_op_affine(c.op, C, 4, g, b, ob);
            else usefulchain::apply_op(c.op, C, 4, ob);
            CHECK(usefulchain::edge_ok(reg, pid, c.op, 4, ob.data(), ob.size()), c.name);
            // the same bytes under the WRONG op never pass (op-bound commitments)
            const auto wrong = (c.op == usefulchain::ChainOp::GELU_TANH) ? usefulchain::ChainOp::ROPE : usefulchain::ChainOp::GELU_TANH;
            CHECK(!usefulchain::edge_ok(reg, pid, wrong, 4, ob.data(), ob.size()), "op-bound: the bytes of another op are refused");
        }
        std::vector<std::uint8_t> rb;
        usefulchain::apply_op_affine(usefulchain::ChainOp::RMSNORM_AFFINE, C, 4, nullptr, nullptr, rb);
        reg[usefulwork::content_identity(4, {8})] = cc_free;
        CHECK(usefulchain::edge_check(usefulchain::ChainRegistryView{reg, {}, 0, 0}, usefulwork::content_identity(4, {8}),
                                      usefulchain::ChainOp::RMSNORM_AFFINE, 4, rb.data(), rb.size())
              == usefulchain::EdgeStatus::AFFINE_UNBOUND, "RMSNorm against an affine-free parent -> AFFINE_UNBOUND");
    }

    // ---------- S7: names + the live edge ----------
    {
        usefulchain::ChainOp o = usefulchain::ChainOp::IDENTITY;
        CHECK(usefulchain::chain_op_from_name("gelu_tanh", sizeof("gelu_tanh") - 1, o) && o == usefulchain::ChainOp::GELU_TANH
              && usefulchain::chain_op_from_name("rope_transpose", sizeof("rope_transpose") - 1, o) && o == usefulchain::ChainOp::ROPE_TRANSPOSE
              && std::strcmp(usefulchain::chain_op_name(usefulchain::ChainOp::ATTN_SOFTMAX), "attn_softmax") == 0,
              "the transformer op names round-trip");
        explorer::g_chain_commits.clear();
        explorer::g_chain_epochs.clear();
        explorer::g_chain_epoch = 0;
        explorer::g_chain_retention_epochs = 0;
        const std::vector<fp::fe> C = mat_fe({{1, 2, 3, 4}, {10, 20, 30, 40}, {-5, 6, -7, 8}, {5, 5, 6, 5}});
        const std::int64_t g[4] = {1ll << 15, 1ll << 16, 1ll << 14, 3ll << 15};
        const std::int64_t b[4] = {0, 1ll << 15, -(1ll << 15), 7};
        const usefulwork::ContentId pid = usefulwork::content_identity(4, {9});
        explorer::g_chain_commits[pid] = usefulchain::chain_commit_all(C, 4, g, b);
        explorer::g_chain_epochs[pid] = 0;
        std::vector<std::uint8_t> gb, rb_;
        usefulchain::apply_op(usefulchain::ChainOp::GELU_TANH, C, 4, gb);
        usefulchain::apply_op_affine(usefulchain::ChainOp::RMSNORM_AFFINE, C, 4, g, b, rb_);
        const std::string a_hex = std::string(4 * 4 * 64, '0');
        auto child = [&](const std::string& b_hex, const char* op) {
            return call(post_req("/submit_gemm", "{\"n\":4,\"a\":\"" + a_hex + "\",\"b\":\"" + b_hex
                + "\",\"chain_b_parent\":\"" + cid_hex(pid) + "\",\"chain_b_op\":\"" + op + "\"}"));
        };
        const std::string ok = child(hex(gb), "gelu_tanh");
        CHECK(ok.find("200") != std::string::npos, "a gelu_tanh child edge QUEUES");
        const std::string bad = child(hex(gb), "rope");
        CHECK(bad.find("400") != std::string::npos && bad.find("MISMATCH") != std::string::npos,
              "gelu bytes declared as rope -> 400 MISMATCH");
        const std::string rn = child(hex(rb_), "rmsnorm_affine");
        CHECK(rn.find("200") != std::string::npos, "an rmsnorm_affine child edge QUEUES against a parent whose model carries gamma/beta");
        explorer::g_chain_commits.clear();
        explorer::g_chain_epochs.clear();
    }

    if (fails == 0) std::printf("step82: ALL PASS\n");
    else std::printf("step82: %d FAILURES\n", fails);
    return fails == 0 ? 0 : 1;
}
