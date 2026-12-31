// HSMA :: claim_worker.cpp - P14 (CA-R405): the INDEPENDENT WORKER.
//
// The worker/verifier split, the computing side: THIS process (a different
// binary from the node, a different PID) performs the GEMM, generates the
// sum-check proof, and emits the claim body the experiment POSTs to an
// external-proof node. The node never sees this process's computation —
// it receives (a, b, C, proof) and runs verify_gemm_v2, which folds the
// O(n^2) witness and checks the sum-check identity WITHOUT performing the
// n^3 multiply. Honest scope (stated, not blurred): the worker and the
// verifier here share a host; two PHYSICAL machines remains the owned
// milestone. The split this receipt proves is the ARCHITECTURE split:
// the computing role and the verifying role are different programs, and
// the verifier's work is O(n^2) + sum-check, never the n^3 recompute.
//
// Usage:
//   claim_worker <n> <a_hex_file> <b_hex_file> <out_json_file>
// The input hex files carry n*n canonical 32-byte LE field elements each
// (the exact bytes the claim's "a"/"b" members carry). The output JSON:
//   {"n": N, "worker_pid": PID, "c": <hex>, "proof": <hex>,
//    "prove_ms_us": <integer us>, "gemm_ms_us": <integer us>,
//    "proof_wire_bytes": <len>}
// Fail-closed: any parse/shape error exits nonzero with a message on stderr.
#include <hsma/pouw.hpp>
#include <hsma/pouw/gemm_backend.hpp>
#include <hsma/proofserde.hpp>
#include <hsma/fe.hpp>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <chrono>
#include <fstream>
#include <sstream>
#include <unistd.h>

using namespace hsma;

static std::string read_file(const char* path) {
    std::ifstream f(path, std::ios::binary);
    std::stringstream ss;
    ss << f.rdbuf();
    std::string s = ss.str();
    // tolerate a trailing newline
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
    return s;
}
static std::vector<std::uint8_t> unhex(const std::string& h, std::size_t expect) {
    auto hx = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1; };
    if (h.size() != expect * 2) return {};
    std::vector<std::uint8_t> out;
    out.reserve(expect);
    for (std::size_t i = 0; i + 1 < h.size(); i += 2) {
        const int hi = hx(h[i]), lo = hx(h[i + 1]);
        if (hi < 0 || lo < 0) return {};
        out.push_back((std::uint8_t)((hi << 4) | lo));
    }
    return out;
}
static std::string hex(const std::uint8_t* p, std::size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (std::size_t i = 0; i < n; ++i) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
    return s;
}

// a RAW binary reader (no trailing-whitespace trim: a field element may end in 0x0A)
static std::vector<std::uint8_t> read_raw(const char* path) {
    std::ifstream f(path, std::ios::binary);
    return std::vector<std::uint8_t>((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}
// P23 (DEF-465): the LARGE-CLAIM mode. `claim_worker <n> <a.bin> <b.bin> <out_dir> --raw [--challenge-law X]`
// reads a and b as RAW canonical LE bytes (no hex) and writes <out_dir>/c.bin and
// <out_dir>/proof.bin for the node's --large-claim-dir delivery. No band check
// here: the node's --claim-n-max is the law (the worker is untrusted anyway).
static bool write_raw(const char* path, const std::uint8_t* p, std::size_t n) {
    std::ofstream o(path, std::ios::binary);
    o.write(reinterpret_cast<const char*>(p), (std::streamsize)n);
    return o.good();
}
int main(int argc, char** argv) {
    if (argc >= 6 && std::strcmp(argv[5], "--raw") == 0) {
        // optional: --challenge-law sponge|sha2 (default sponge, the worker's historical default)
        if (argc == 8 && std::strcmp(argv[6], "--challenge-law") == 0) {
            if (std::strcmp(argv[7], "sponge") != 0 && std::strcmp(argv[7], "sha2") != 0) { std::fprintf(stderr, "--challenge-law must be sponge or sha2\n"); return 2; }
            pouw::g_challenge_law = argv[7];
        } else if (argc != 6) { std::fprintf(stderr, "usage: claim_worker <n> <a.bin> <b.bin> <out_dir> --raw [--challenge-law sponge|sha2]\n"); return 2; }
        const unsigned n = (unsigned)std::strtoul(argv[1], nullptr, 10);
        if (n == 0 || n > 16384) { std::fprintf(stderr, "n out of range (1..16384)\n"); return 2; }
        const std::size_t need = (std::size_t)n * n * 32;
        const auto a_raw = read_raw(argv[2]), b_raw = read_raw(argv[3]);
        if (a_raw.size() != need || b_raw.size() != need) { std::fprintf(stderr, "a/b raw must be %zu bytes each (got %zu, %zu)\n", need, a_raw.size(), b_raw.size()); return 2; }
        std::vector<fp::fe> A(need / 32), B(need / 32), C(need / 32);
        for (std::size_t k = 0; k < A.size(); ++k) {
            const auto ra = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(a_raw.data() + k * 32));
            const auto rb = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(b_raw.data() + k * 32));
            if (!ra.ok || !rb.ok) { std::fprintf(stderr, "non-canonical field element at %zu\n", k); return 2; }
            A[k] = ra.value; B[k] = rb.value;
        }
        const auto tg0 = std::chrono::steady_clock::now();
        pouw::gemm(A.data(), B.data(), C.data(), n);
        const auto tg1 = std::chrono::steady_clock::now();
        const auto tp0 = std::chrono::steady_clock::now();
        const auto P = pouw::prove_gemm_v2(A, B, C, n, n, n);
        const auto tp1 = std::chrono::steady_clock::now();
        const auto tv0 = std::chrono::steady_clock::now();
        const bool ok = pouw::verify_gemm_v2(P, A, B, C);
        const auto tv1 = std::chrono::steady_clock::now();
        if (!ok) { std::fprintf(stderr, "self-check FAILED\n"); return 3; }
        const auto wire = proofserde::serialize_gemm_proof_v2(P);
        std::vector<std::uint8_t> craw(C.size() * 32);
        for (std::size_t k = 0; k < C.size(); ++k) fp::fe_to_le_bytes(C[k], reinterpret_cast<std::byte*>(craw.data() + k * 32));
        const std::string dir = argv[4];
        if (!write_raw((dir + "/c.bin").c_str(), craw.data(), craw.size())) { std::fprintf(stderr, "write c.bin failed\n"); return 2; }
        if (!write_raw((dir + "/proof.bin").c_str(), wire.data(), wire.size())) { std::fprintf(stderr, "write proof.bin failed\n"); return 2; }
        std::printf("{\"n\":%u,\"gemm_us\":%lld,\"prove_us\":%lld,\"verify_us\":%lld,\"proof_wire_bytes\":%zu}\n", n,
            (long long)std::chrono::duration_cast<std::chrono::microseconds>(tg1 - tg0).count(),
            (long long)std::chrono::duration_cast<std::chrono::microseconds>(tp1 - tp0).count(),
            (long long)std::chrono::duration_cast<std::chrono::microseconds>(tv1 - tv0).count(), wire.size());
        return 0;
    }
    if (argc != 5 && !(argc == 7 && std::strcmp(argv[5], "--challenge-law") == 0)) {
        std::fprintf(stderr, "usage: claim_worker <n> <a_hex_file> <b_hex_file> <out_json_file> [--challenge-law sponge|sha2]\n");
        return 2;
    }
    if (argc == 7) {
        // P20 (DEF-446): the worker's challenge law must match the verifier's
        if (std::strcmp(argv[6], "sponge") != 0 && std::strcmp(argv[6], "sha2") != 0) {
            std::fprintf(stderr, "--challenge-law must be sponge or sha2\n"); return 2; }
        pouw::g_challenge_law = argv[6];
    }
    const unsigned n = (unsigned)std::strtoul(argv[1], nullptr, 10);
    if (n == 0 || n > 256) { std::fprintf(stderr, "n out of the claim band\n"); return 2; }
    const auto a_raw = unhex(read_file(argv[2]), (std::size_t)n * n * 32);
    const auto b_raw = unhex(read_file(argv[3]), (std::size_t)n * n * 32);
    if (a_raw.empty() || b_raw.empty()) {
        std::fprintf(stderr, "a/b hex malformed (must be %u*%u*32 bytes canonical LE)\n", n, n);
        return 2;
    }
    std::vector<fp::fe> A((std::size_t)n * n), B((std::size_t)n * n), C((std::size_t)n * n);
    for (std::size_t k = 0; k < A.size(); ++k) {
        const auto ra = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(a_raw.data() + k * 32));
        const auto rb = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(b_raw.data() + k * 32));
        if (!ra.ok || !rb.ok) { std::fprintf(stderr, "non-canonical field element at %zu\n", k); return 2; }
        A[k] = ra.value; B[k] = rb.value;
    }
    const auto tg0 = std::chrono::steady_clock::now();
    pouw::gemm(A.data(), B.data(), C.data(), n);
    const auto tg1 = std::chrono::steady_clock::now();
    const auto tp0 = std::chrono::steady_clock::now();
    const auto P = pouw::prove_gemm_v2(A, B, C, n, n, n);
    const auto tp1 = std::chrono::steady_clock::now();
    // the worker SELF-CHECKS before delivery (a worker that cannot verify
    // its own proof does not submit — the honest-prover discipline)
    if (!pouw::verify_gemm_v2(P, A, B, C)) {
        std::fprintf(stderr, "self-check FAILED: the worker's own proof did not verify\n");
        return 3;
    }
    const auto wire = proofserde::serialize_gemm_proof_v2(P);
    std::vector<std::uint8_t> craw(C.size() * 32);
    for (std::size_t k = 0; k < C.size(); ++k)
        fp::fe_to_le_bytes(C[k], reinterpret_cast<std::byte*>(craw.data() + k * 32));

    std::ofstream out(argv[4], std::ios::binary);
    out << "{\"n\":" << n
        << ",\"worker_pid\":" << (long long)getpid()
        << ",\"c\":\"" << hex(craw.data(), craw.size())
        << "\",\"proof\":\"" << hex(wire.data(), wire.size())
        << "\",\"gemm_us\":" << std::chrono::duration_cast<std::chrono::microseconds>(tg1 - tg0).count()
        << ",\"prove_us\":" << std::chrono::duration_cast<std::chrono::microseconds>(tp1 - tp0).count()
        << ",\"proof_wire_bytes\":" << wire.size()
        << "}\n";
    if (!out.good()) { std::fprintf(stderr, "write failed\n"); return 2; }
    std::fprintf(stderr, "[worker] pid %lld: gemm %lld us, prove %lld us, proof wire %zu B — claim body written\n",
        (long long)getpid(),
        (long long)std::chrono::duration_cast<std::chrono::microseconds>(tg1 - tg0).count(),
        (long long)std::chrono::duration_cast<std::chrono::microseconds>(tp1 - tp0).count(),
        wire.size());
    return 0;
}
