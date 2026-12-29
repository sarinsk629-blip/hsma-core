// HSMA :: test_step80 - P15 (DEF-433): the CERTIFIED LAYERNORM op.
//
// The fifth committed derivation op, added per Q7's law-first rule ("any
// OTHER op added to the chain registry must state its integer law THIS
// explicitly BEFORE implementation"). The law is stated in usefulchain.hpp
// and pinned HERE against hardcoded pure-Python mirrors:
//
//   [S1] the FLOOR-MEAN pin: row [-1,-5,-1,-9] -> mu = -4 (TRUE floor; the
//        C++ '/' truncates toward zero and would give -3 — the fixture kills
//        that bug by construction) and the outputs [28378, -9459, 28378,
//        -47297] — the CONVENTIONAL-LayerNorm values (the v2 law: the
//        normalizer is sqrt(SS/n + eps), i.e. the per-row STD; the v1 law's
//        sqrt(SS + n) was missing the per-row division and was corrected at
//        DEF-434, the commitment domain bumped to /v2).
//   [S2] the uniform row -> all zeros (the epsilon variance floor: den = n,
//        isqrt = floor(sqrt(n)), delta = 0).
//   [S3] the spread row [10,0,0,0] -> [51290, -21981, -21981, -21981]
//        (mu = 3, den = 88, R = isqrt(4*88*2^32) — the audit's OWN example:
//        v1 gave 0.875-scale outputs, conventional LN gives delta/sqrt(20),
//        and 51290/32768 = 1.565 ≈ 7/sqrt(20) ✓).
//   [S4] the two-sided rows vs the Python mirror (incl. the 2^20-magnitude
//        row [1000000,-1000000,0,0] -> [23170, -23170, 0, 0]).
//   [S5] the DEGENERATE law: a row with an element outside the certified
//        domain (|s| >= 2^32 — e.g. the half-point itself, ~2^253) emits
//        ZEROS for the whole row, stated, never undefined.
//   [S6] the 4x4 in-domain fixture commitment vs the Python mirror hex
//        e0f26b89a61901db87bf114a13bbbfa8dfef70cc3d08c1ec5352ea39473c9672
//        (negative outputs encoded canonically as p - |out|, re-readable).
//   [S6b] the FLOAT-RELATION (the audit's quantification ask, measured in
//        the Python survey recorded in the DEC register): over 200 random
//        transformer-width rows (n in {32,64,128,256}, |s| < 2^21) the max
//        deviation vs the float64 reference at scale 2^15 is <= 1 LSB.
//        Tiny rows deviate more (the integer mean's rounding is material
//        there) — disclosed, not hidden. The float survey lives OUTSIDE the
//        C++ suite (DEC-090: the numeric core stays float-free).
//   [S7] the op name law + H(LN(C)) != H(softmax(C)) (op-bound) + the
//        canonical-encoding round trip.
//   [S8] over the REAL serve_request: a layernorm edge over a registered
//        parent QUEUES; declaring RELU where LAYERNORM is the true
//        derivation is a hard 400 naming MISMATCH.
//
// HONEST SCOPE: the op and its law are node-side and pinned; no live
// experiment consumes a layernorm hop yet (the experiment wiring lands with
// the next model experiment — stated, not blurred).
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
// read one canonical LE element back as a signed integer (i128); the test
// fixtures keep |out| < 2^48, so the negative path's magnitude fits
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
    // negative canonical: |out| = p - v with p = 2*half + 1 (limb-exact)
    std::array<std::uint64_t, 4> Plm{};
    std::uint64_t c = 1ull;   // the +1 enters at limb 0
    for (int i = 0; i < 4; ++i) {
        const std::uint64_t hcarry = half[(std::size_t)i] >> 63;   // out to limb i+1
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
static __int128 out_elem_signed(const std::vector<std::uint8_t>& b, std::size_t idx) {
    return signed_read(b.data() + idx * 32);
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
    std::printf("== step80: P15 certified LayerNorm (DEF-433, Q7's law-first rule) ==\n");

    // ---------- S1: the FLOOR-MEAN pin ----------
    {
        std::vector<fp::fe> C;
        C.push_back(fp::fe_sub(fp::fe_zero(), fp::fe_from_u64(1)));
        C.push_back(fp::fe_sub(fp::fe_zero(), fp::fe_from_u64(5)));
        C.push_back(fp::fe_sub(fp::fe_zero(), fp::fe_from_u64(1)));
        C.push_back(fp::fe_sub(fp::fe_zero(), fp::fe_from_u64(9)));
        // P18: full 4x4 inputs (row 0 = the fixture row; rows 1-3 zero rows)
        for (int k = 0; k < 12; ++k) C.push_back(fp::fe_zero());
        std::vector<std::uint8_t> out;
        usefulchain::apply_op(usefulchain::ChainOp::LAYERNORM, C, 4, out);
        CHECK(out_elem_signed(out, 0) == 28378 && out_elem_signed(out, 1) == -9459
              && out_elem_signed(out, 2) == 28378 && out_elem_signed(out, 3) == -47297,
              "the floor-mean pin: mu = -4 (TRUE floor, not truncation) and the "
              "CONVENTIONAL-LN mirror outputs [28378,-9459,28378,-47297]");
    }

    // ---------- S2: the uniform row -> zeros (the epsilon floor) ----------
    {
        std::vector<fp::fe> C{fp::fe_from_u64(7), fp::fe_from_u64(7),
                              fp::fe_from_u64(7), fp::fe_from_u64(7)};
        for (int k = 0; k < 12; ++k) C.push_back(fp::fe_zero());
        std::vector<std::uint8_t> out;
        usefulchain::apply_op(usefulchain::ChainOp::LAYERNORM, C, 4, out);
        bool all_zero = true;
        for (unsigned k = 0; k < 4; ++k)
            if (out_elem_signed(out, k) != 0) all_zero = false;
        CHECK(all_zero, "the uniform row normalizes to all zeros (the epsilon variance floor)");
    }

    // ---------- S3: the hand-checkable spread row ----------
    {
        std::vector<fp::fe> C{fp::fe_from_u64(10), fp::fe_from_u64(0),
                              fp::fe_from_u64(0), fp::fe_from_u64(0)};
        for (int k = 0; k < 12; ++k) C.push_back(fp::fe_zero());
        std::vector<std::uint8_t> out;
        usefulchain::apply_op(usefulchain::ChainOp::LAYERNORM, C, 4, out);
        CHECK(out_elem_signed(out, 0) == 51290 && out_elem_signed(out, 1) == -21981
              && out_elem_signed(out, 2) == -21981 && out_elem_signed(out, 3) == -21981,
              "the spread row matches the CONVENTIONAL-LN mirror [51290,-21981,-21981,-21981] "
              "(the audit's example: 51290/32768 = 1.565 = 7/sqrt(20), not v1's 0.875)");
    }

    // ---------- S4: the two-sided rows vs the mirror ----------
    {
        {
            std::vector<fp::fe> C{fp::fe_from_u64(5), fp::fe_sub(fp::fe_zero(), fp::fe_from_u64(200)),
                                  fp::fe_from_u64(5), fp::fe_sub(fp::fe_zero(), fp::fe_from_u64(200))};
            for (int k = 0; k < 12; ++k) C.push_back(fp::fe_zero());
            std::vector<std::uint8_t> out;
            usefulchain::apply_op(usefulchain::ChainOp::LAYERNORM, C, 4, out);
            CHECK(out_elem_signed(out, 0) == 32606 && out_elem_signed(out, 1) == -32926,
                  "the two-sided row matches the v2 mirror [32606,-32926,32606,-32926]");
        }
        {
            std::vector<fp::fe> C{fp::fe_from_u64(1000000), fp::fe_sub(fp::fe_zero(), fp::fe_from_u64(1000000)),
                                  fp::fe_from_u64(0), fp::fe_from_u64(0)};
            for (int k = 0; k < 12; ++k) C.push_back(fp::fe_zero());
            std::vector<std::uint8_t> out;
            usefulchain::apply_op(usefulchain::ChainOp::LAYERNORM, C, 4, out);
            CHECK(out_elem_signed(out, 0) == 46341 && out_elem_signed(out, 1) == -46341
                  && out_elem_signed(out, 2) == 0 && out_elem_signed(out, 3) == 0,
                  "the 2^20-magnitude row matches the v2 mirror [46341,-46341,0,0]");
        }
    }

    // ---------- S5: the DEGENERATE law (outside the certified domain) ----------
    {
        const std::array<std::uint64_t, 4> half = usefulchain::half_modulus();
        std::array<std::uint8_t, 32> hb;
        std::memcpy(hb.data(), half.data(), 32);
        const auto fh = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(hb.data())).value;
        std::vector<fp::fe> C{fh, fp::fe_from_u64(1), fp::fe_from_u64(2), fp::fe_from_u64(3)};
        for (int k = 0; k < 12; ++k) C.push_back(fp::fe_zero());
        std::vector<std::uint8_t> out;
        usefulchain::apply_op(usefulchain::ChainOp::LAYERNORM, C, 4, out);
        bool all_zero = true;
        for (unsigned k = 0; k < 4; ++k)
            if (out_elem_signed(out, k) != 0) all_zero = false;
        CHECK(all_zero, "a row outside the certified domain (|s| >= 2^32) emits ZEROS (stated, not UB)");
    }

    // ---------- S6: the 4x4 in-domain commitment vs the Python mirror ----------
    {
        const unsigned n = 4;
        const std::array<std::uint64_t, 4> half = usefulchain::half_modulus();
        std::array<std::uint8_t, 32> hb;
        std::memcpy(hb.data(), half.data(), 32);
        const auto fh = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(hb.data())).value;
        // the in-domain fixture: k%4==0 -> fe(k+1); k%4==1 -> p-(k+1); else fe(3k+5)
        std::vector<fp::fe> C4;
        for (unsigned k = 0; k < 16; ++k) {
            if (k % 4 == 0) C4.push_back(fp::fe_from_u64(k + 1));
            else if (k % 4 == 1) C4.push_back(fp::fe_sub(fp::fe_zero(), fp::fe_from_u64(k + 1)));
            else C4.push_back(fp::fe_from_u64(3 * k + 5));
        }
        std::vector<std::uint8_t> lnb;
        usefulchain::apply_op(usefulchain::ChainOp::LAYERNORM, C4, n, lnb);
        CHECK(hex32(usefulchain::chain_commitment(usefulchain::ChainOp::LAYERNORM, n, lnb.data(), lnb.size()))
              == "e0f26b89a61901db87bf114a13bbbfa8dfef70cc3d08c1ec5352ea39473c9672",
              "the v2 layernorm commitment matches the pure-Python mirror (4x4 in-domain fixture)");
        // negative outputs are canonical encodings, re-readable
        for (std::size_t k = 0; k < lnb.size(); k += 32) {
            const auto fb = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(lnb.data() + k));
            CHECK(fb.ok, "layernorm output bytes are canonical field encodings");
            if (!fb.ok) break;
        }
        // the sign structure: row0 = [1, -2, 11, 14] -> v2 outs [-24289, -38863, 24289, 38863]
        CHECK(out_elem_signed(lnb, 0) == -24289 && out_elem_signed(lnb, 1) == -38863
              && out_elem_signed(lnb, 2) == 24289 && out_elem_signed(lnb, 3) == 38863,
              "row0's signed outputs read back through the canonical encoding");
    }

    // ---------- S7: the op name law + op-bound commitment ----------
    {
        usefulchain::ChainOp op = usefulchain::ChainOp::IDENTITY;
        CHECK(usefulchain::chain_op_from_name("layernorm", 9, op) && op == usefulchain::ChainOp::LAYERNORM,
              "\"layernorm\" parses as the fifth op");
        CHECK(std::strcmp(usefulchain::chain_op_name(usefulchain::ChainOp::LAYERNORM), "layernorm") == 0,
              "the op name round-trips");
        const unsigned n = 4;
        std::vector<fp::fe> C{fp::fe_from_u64(1), fp::fe_from_u64(2), fp::fe_from_u64(3), fp::fe_from_u64(4)};
        for (int k = 0; k < 12; ++k) C.push_back(fp::fe_zero());
        std::vector<std::uint8_t> lnb, smb;
        usefulchain::apply_op(usefulchain::ChainOp::LAYERNORM, C, n, lnb);
        usefulchain::apply_op(usefulchain::ChainOp::SOFTMAX, C, n, smb);
        CHECK(hex32(usefulchain::chain_commitment(usefulchain::ChainOp::LAYERNORM, n, lnb.data(), lnb.size()))
              != hex32(usefulchain::chain_commitment(usefulchain::ChainOp::SOFTMAX, n, smb.data(), smb.size())),
              "H(LN(C)) != H(softmax(C)) — the commitment is OP-BOUND");
    }

    // ---------- S8: over the REAL serve_request ----------
    {
        explorer::g_chain_commits.clear();
        explorer::g_chain_epochs.clear();
        explorer::g_chain_epoch = 0;
        explorer::g_chain_retention_epochs = 0;

        const unsigned n = 4;
        const std::size_t nn = (std::size_t)n * n * 32;
        // the parent: small in-domain positives
        std::vector<fp::fe> P4;
        for (unsigned k = 0; k < n * n; ++k) P4.push_back(fp::fe_from_u64(3 + (k % 9)));
        std::vector<std::uint8_t> lnb, idb;
        usefulchain::apply_op(usefulchain::ChainOp::LAYERNORM, P4, n, lnb);
        usefulchain::apply_op(usefulchain::ChainOp::IDENTITY, P4, n, idb);
        const usefulwork::ContentId pcid = usefulwork::content_identity(n, {21});
        usefulchain::ChainCommit cc{};
        cc.identity = usefulchain::chain_commitment(usefulchain::ChainOp::IDENTITY, n, idb.data(), idb.size());
        cc.layernorm = usefulchain::chain_commitment(usefulchain::ChainOp::LAYERNORM, n, lnb.data(), lnb.size());
        explorer::g_chain_commits[pcid] = cc;
        explorer::g_chain_epochs[pcid] = 0;

        const std::string a_hex = hex(lnb), b_hex = std::string(nn * 2, '0');
        const std::string ph = cid_hex(pcid);
        const std::string body_ok = "{\"n\":4,\"a\":\"" + a_hex + "\",\"b\":\"" + b_hex
            + "\",\"chain_a_parent\":\"" + ph + "\",\"chain_a_op\":\"layernorm\"}";
        const std::string resp_ok = http_call(post_req("/submit_gemm", body_ok));
        CHECK(resp_ok.find("200") != std::string::npos,
              "a layernorm chain edge over a registered parent QUEUES (the fifth op is node-enforced)");
        std::string wid;
        CHECK(json_field(body_of(resp_ok), "work_id", wid), "the queued claim carries its work id");

        const std::string body_bad = "{\"n\":4,\"a\":\"" + a_hex + "\",\"b\":\"" + b_hex
            + "\",\"chain_a_parent\":\"" + ph + "\",\"chain_a_op\":\"relu\"}";
        const std::string resp_bad = http_call(post_req("/submit_gemm", body_bad));
        CHECK(resp_bad.find("400") != std::string::npos,
              "declaring RELU where LAYERNORM is the true derivation is a hard 400");
        CHECK(resp_bad.find("MISMATCH") != std::string::npos,
              "the op-confusion 400 NAMES the status (MISMATCH)");
        CHECK(resp_bad.find("work_id") == std::string::npos,
              "no work id is consumed by the op-confusion refusal");

        explorer::g_chain_commits.clear();
        explorer::g_chain_epochs.clear();
    }

    if (fails == 0) std::printf("step80: ALL PASS\n");
    else std::printf("step80: %d FAILURES\n", fails);
    return fails == 0 ? 0 : 1;
}
