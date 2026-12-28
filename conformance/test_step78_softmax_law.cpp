// HSMA :: test_step78 - P14 (DEF-431): the CERTIFIED QUANTIZED-SOFTMAX op.
//
// Residual #6 said the node "cannot re-derive a softmax yet". P14 closes the
// softmax hop with the certified table law — and per Q7's own rule ("any
// OTHER op added to the chain registry must state its integer law THIS
// explicitly BEFORE implementation") the law is stated in usefulchain.hpp
// and pinned HERE, fixture by fixture, against hardcoded pure-Python mirrors:
//
//   [S1] the certified table: CERT_EXP[k] = round(exp(-k) * 2^32) — hardcoded
//        mirror constants (the same discipline as the half-point limbs in
//        step76); the k >= 23 natural zeros; the table max boundary.
//   [S2] the row law over hand-checkable fixtures vs the Python mirror:
//        the uniform row, a positive-spread row, an all-negative row, the
//        d > 64 zeroing (the law's tail), the half-point boundary (an element
//        EXACTLY at (p-1)/2 is the positive max; half+1 is the first negative),
//        and the round-half-up direction (a .49 fraction rounds DOWN — pinned
//        against the exact integer formula, not float).
//   [S3] the full-matrix commitment: the 4x4 step76 fixture committed under
//        the SOFTMAX domain string matches the Python mirror hex — the
//        commitment is op-bound (H(softmax(C)) != H(relu(C))).
//   [S4] over the REAL serve_request: a softmax chain edge QUEUES (the
//        registered parent's certified-softmax derivation re-derives), the
//        WRONG op (relu where softmax is the true derivation) is a hard 400
//        naming MISMATCH — the op confusion the attention receipt probes,
//        now pinned at the node door for the new op.
//
// ONE process, the REAL serve_request over a socketpair (the step75/76
// harness). The float64 reference relation (|certified - numpy| <= 1) is the
// EXPERIMENT's assertion, disclosed in the receipt — this test pins the
// EXACT integer law.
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
// one output element of the softmax op as u64 (the outputs are in [0, 2^15])
static std::uint64_t out_elem(const std::vector<std::uint8_t>& b, std::size_t idx) {
    return *reinterpret_cast<const std::uint64_t*>(b.data() + idx * 32);
}

int main() {
    setenv("HSMA_TESTNET_CPU_FOLD", "1", 1);
    std::printf("== step78: P14 certified quantized-softmax (DEF-431, Q7's law-first rule) ==\n");

    // ---------- S1: the certified table vs the Python mirrors ----------
    CHECK(usefulchain::CERT_EXP[0] == 4294967296ull,
          "CERT_EXP[0] = 2^32 (round(exp(0)*2^32), the max element's numerator)");
    CHECK(usefulchain::CERT_EXP[1] == 1580030169ull,
          "CERT_EXP[1] matches the pure-Python mirror round(e^-1 * 2^32)");
    CHECK(usefulchain::CERT_EXP[7] == 3916503ull,
          "CERT_EXP[7] matches the pure-Python mirror round(e^-7 * 2^32)");
    CHECK(usefulchain::CERT_EXP[22] == 1ull,
          "CERT_EXP[22] = 1 (the last nonzero entry)");
    CHECK(usefulchain::CERT_EXP[23] == 0ull,
          "CERT_EXP[23] rounds to 0 (e^-23 * 2^15 < 1/2 at the output scale)");
    CHECK(usefulchain::CERT_EXP[usefulchain::SOFTMAX_TABLE_MAX] == 0ull,
          "the table max entry is the natural zero");
    CHECK(usefulchain::SOFTMAX_SCALE == 32768ull,
          "SOFTMAX_SCALE = 2^15 (the attention law's quantization scale)");
    // the op name law
    usefulchain::ChainOp op = usefulchain::ChainOp::IDENTITY;
    CHECK(usefulchain::chain_op_from_name("softmax", 7, op) && op == usefulchain::ChainOp::SOFTMAX,
          "\"softmax\" parses as the fourth op");
    CHECK(std::strcmp(usefulchain::chain_op_name(usefulchain::ChainOp::SOFTMAX), "softmax") == 0,
          "the op name round-trips");

    // ---------- S2: the row law fixtures vs the Python mirror ----------
    {
        const unsigned n = 4;
        // [10, 0, 0, 0] -> [32764, 1, 1, 1]  (the Python mirror, exact ints)
        {
            std::vector<fp::fe> C{fp::fe_from_u64(10), fp::fe_from_u64(0), fp::fe_from_u64(0), fp::fe_from_u64(0)};
            std::vector<std::uint8_t> out;
            usefulchain::apply_op(usefulchain::ChainOp::SOFTMAX, C, n, out);
            CHECK(out_elem(out, 0) == 32764ull && out_elem(out, 1) == 1ull
                  && out_elem(out, 2) == 1ull && out_elem(out, 3) == 1ull,
                  "the positive-spread row matches the Python mirror [32764,1,1,1]");
        }
        // [-1, -5, -1, -9] -> [16233, 297, 16233, 5]  (an ALL-NEGATIVE row)
        {
            std::vector<fp::fe> C;
            C.push_back(fp::fe_sub(fp::fe_zero(), fp::fe_from_u64(1)));
            C.push_back(fp::fe_sub(fp::fe_zero(), fp::fe_from_u64(5)));
            C.push_back(fp::fe_sub(fp::fe_zero(), fp::fe_from_u64(1)));
            C.push_back(fp::fe_sub(fp::fe_zero(), fp::fe_from_u64(9)));
            std::vector<std::uint8_t> out;
            usefulchain::apply_op(usefulchain::ChainOp::SOFTMAX, C, n, out);
            CHECK(out_elem(out, 0) == 16233ull && out_elem(out, 1) == 297ull
                  && out_elem(out, 2) == 16233ull && out_elem(out, 3) == 5ull,
                  "the all-negative row matches the Python mirror [16233,297,16233,5]");
        }
        // [100, 30, 100, 30] -> [16384, 0, 16384, 0]  (d = 70 > the table: zeroed)
        {
            std::vector<fp::fe> C{fp::fe_from_u64(100), fp::fe_from_u64(30),
                                  fp::fe_from_u64(100), fp::fe_from_u64(30)};
            std::vector<std::uint8_t> out;
            usefulchain::apply_op(usefulchain::ChainOp::SOFTMAX, C, n, out);
            CHECK(out_elem(out, 0) == 16384ull && out_elem(out, 1) == 0ull,
                  "the d > 64 tail ZEROES (the law's certified-table boundary)");
        }
        // the uniform row [7, 7, 7, 7] -> [8192, 8192, 8192, 8192] (2^15/4)
        {
            std::vector<fp::fe> C{fp::fe_from_u64(7), fp::fe_from_u64(7),
                                  fp::fe_from_u64(7), fp::fe_from_u64(7)};
            std::vector<std::uint8_t> out;
            usefulchain::apply_op(usefulchain::ChainOp::SOFTMAX, C, n, out);
            CHECK(out_elem(out, 0) == 8192ull && out_elem(out, 1) == 8192ull
                  && out_elem(out, 2) == 8192ull && out_elem(out, 3) == 8192ull,
                  "the uniform row -> round(2^15/n) = 8192 exactly");
        }
        // the half-point boundary: [half, half+1, 0, 0] -> [32768, 0, 0, 0]
        // (the element EXACTLY at (p-1)/2 is the POSITIVE max; half+1 is the
        //  first negative encoding — the SAME house law as relu, Q7 answered)
        {
            const std::array<std::uint64_t, 4> half = usefulchain::half_modulus();
            std::array<std::uint8_t, 32> hb;
            std::memcpy(hb.data(), half.data(), 32);
            const auto fh = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(hb.data()));
            std::vector<fp::fe> C{fh.value};
            {
                std::array<std::uint8_t, 32> pb;
                const auto hp1 = fp::fe_add(fh.value, fp::fe_one());
                fp::fe_to_le_bytes(hp1, reinterpret_cast<std::byte*>(pb.data()));
                C.push_back(fh.value);   // placeholder replaced below
                C[1] = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(pb.data())).value;
                (void)pb;
            }
            C.push_back(fp::fe_from_u64(0));
            C.push_back(fp::fe_from_u64(0));
            std::vector<std::uint8_t> out;
            usefulchain::apply_op(usefulchain::ChainOp::SOFTMAX, C, n, out);
            CHECK(out_elem(out, 0) == 32768ull,
                  "the EXACT half point is the positive max -> the full scale");
            CHECK(out_elem(out, 1) == 0ull,
                  "half+1 (the first negative encoding) zeroed by the tail law");
        }
        // the ROUND-HALF-UP direction, pinned exactly: row [1, -2, -(half-1), 4]
        // (the step76 C4 fixture's first row) -> [1550, 77, 0, 31140]; the
        // max element's fraction is 0.49... -> rounds DOWN (31140, not 31141)
        {
            const std::array<std::uint64_t, 4> half = usefulchain::half_modulus();
            std::array<std::uint8_t, 32> hb;
            std::memcpy(hb.data(), half.data(), 32);
            const auto fh = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(hb.data()));
            std::vector<fp::fe> C{fp::fe_from_u64(1)};
            {
                const auto m2 = fp::fe_sub(fp::fe_zero(), fp::fe_from_u64(2));
                C.push_back(m2);
            }
            {
                const auto hm1 = fp::fe_sub(fh.value, fp::fe_one());   // half-1
                const auto neg = fp::fe_sub(fp::fe_zero(), hm1);       // -(half-1)
                C.push_back(neg);
            }
            C.push_back(fp::fe_from_u64(4));
            std::vector<std::uint8_t> out;
            usefulchain::apply_op(usefulchain::ChainOp::SOFTMAX, C, n, out);
            CHECK(out_elem(out, 0) == 1550ull && out_elem(out, 1) == 77ull
                  && out_elem(out, 2) == 0ull && out_elem(out, 3) == 31140ull,
                  "the exact-integer round-half-up direction matches the mirror [1550,77,0,31140]");
        }
    }

    // ---------- S3: the full-matrix SOFTMAX commitment vs the Python mirror ----------
    {
        const unsigned n = 4;
        const std::array<std::uint64_t, 4> half = usefulchain::half_modulus();
        std::array<std::uint8_t, 32> hb;
        std::memcpy(hb.data(), half.data(), 32);
        const auto fh = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(hb.data())).value;
        // the EXACT step76 C4 fixture: k%3==0 -> fe(k+1); k%3==1 -> p-(k+1); k%3==2 -> half+k
        std::vector<fp::fe> C4;
        for (unsigned k = 0; k < 16; ++k) {
            if (k % 3 == 0) C4.push_back(fp::fe_from_u64(k + 1));
            else if (k % 3 == 1) C4.push_back(fp::fe_sub(fp::fe_zero(), fp::fe_from_u64(k + 1)));
            else C4.push_back(fp::fe_add(fh, fp::fe_from_u64(k)));
        }
        std::vector<std::uint8_t> smb;
        usefulchain::apply_op(usefulchain::ChainOp::SOFTMAX, C4, n, smb);
        CHECK(hex32(usefulchain::chain_commitment(usefulchain::ChainOp::SOFTMAX, n, smb.data(), smb.size()))
              == "a09cf3e918227fd6df2c6f0faab3c97f91d449c4187c56c800f29afebc838ce1",
              "the softmax commitment matches the pure-Python mirror (4x4 step76 fixture)");
        // op-bound: the SAME bytes under a different op name hash DIFFERENTLY
        std::vector<std::uint8_t> reb;
        usefulchain::apply_op(usefulchain::ChainOp::RELU, C4, n, reb);
        CHECK(hex32(usefulchain::chain_commitment(usefulchain::ChainOp::SOFTMAX, n, smb.data(), smb.size()))
              != hex32(usefulchain::chain_commitment(usefulchain::ChainOp::RELU, n, reb.data(), reb.size())),
              "H(softmax(C)) != H(relu(C)) — the commitment is OP-BOUND");
        // the softmax bytes are canonical field encodings (the ingestion law)
        for (std::size_t k = 0; k < smb.size(); k += 32) {
            const auto fb = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(smb.data() + k));
            CHECK(fb.ok, "softmax output bytes are canonical field encodings");
            if (!fb.ok) break;
        }
    }

    // ---------- S4: over the REAL serve_request ----------
    {
        explorer::g_chain_commits.clear();
        explorer::g_chain_epochs.clear();
        explorer::g_chain_epoch = 0;
        explorer::g_chain_retention_epochs = 0;

        const unsigned n = 4;
        const std::size_t nn = (std::size_t)n * n * 32;
        // the PARENT result fixture: small positives (softmax well-defined)
        std::vector<fp::fe> P4;
        for (unsigned k = 0; k < n * n; ++k) P4.push_back(fp::fe_from_u64(3 + (k % 7)));
        std::vector<std::uint8_t> smb;
        usefulchain::apply_op(usefulchain::ChainOp::SOFTMAX, P4, n, smb);
        std::vector<std::uint8_t> reb;
        usefulchain::apply_op(usefulchain::ChainOp::RELU, P4, n, reb);
        // register the parent (as the settlement site would)
        const usefulwork::ContentId pcid = usefulwork::content_identity(n, {11});
        usefulchain::ChainCommit cc{};
        cc.identity = usefulchain::chain_commitment(usefulchain::ChainOp::IDENTITY, n, smb.data(), smb.size());
        cc.relu = usefulchain::chain_commitment(usefulchain::ChainOp::RELU, n, reb.data(), reb.size());
        std::vector<std::uint8_t> idb;
        usefulchain::apply_op(usefulchain::ChainOp::IDENTITY, P4, n, idb);
        cc.identity = usefulchain::chain_commitment(usefulchain::ChainOp::IDENTITY, n, idb.data(), idb.size());
        cc.softmax = usefulchain::chain_commitment(usefulchain::ChainOp::SOFTMAX, n, smb.data(), smb.size());
        explorer::g_chain_commits[pcid] = cc;
        explorer::g_chain_epochs[pcid] = 0;

        // the child declares its field 'a' = softmax(parent) — the TRUE derivation
        const std::string a_hex = hex(smb), b_hex = std::string(nn * 2, '0');
        const std::string ph = cid_hex(pcid);
        const std::string body_ok = "{\"n\":4,\"a\":\"" + a_hex + "\",\"b\":\"" + b_hex
            + "\",\"chain_a_parent\":\"" + ph + "\",\"chain_a_op\":\"softmax\"}";
        const std::string resp_ok = http_call(post_req("/submit_gemm", body_ok));
        CHECK(resp_ok.find("200") != std::string::npos,
              "a softmax chain edge over a registered parent QUEUES (the hop is node-enforced)");
        std::string wid;
        CHECK(json_field(body_of(resp_ok), "work_id", wid), "the queued claim carries its work id");

        // op confusion: the same bytes declared under relu (the WRONG op) -> 400
        const std::string body_bad = "{\"n\":4,\"a\":\"" + a_hex + "\",\"b\":\"" + b_hex
            + "\",\"chain_a_parent\":\"" + ph + "\",\"chain_a_op\":\"relu\"}";
        const std::string resp_bad = http_call(post_req("/submit_gemm", body_bad));
        CHECK(resp_bad.find("400") != std::string::npos,
              "declaring RELU where SOFTMAX is the true derivation is a hard 400");
        CHECK(resp_bad.find("MISMATCH") != std::string::npos,
              "the op-confusion 400 NAMES the status (MISMATCH)");
        CHECK(resp_bad.find("work_id") == std::string::npos,
              "no work id is consumed by the op-confusion refusal");

        explorer::g_chain_commits.clear();
        explorer::g_chain_epochs.clear();
    }

    if (fails == 0) std::printf("step78: ALL PASS\n");
    else std::printf("step78: %d FAILURES\n", fails);
    return fails == 0 ? 0 : 1;
}
