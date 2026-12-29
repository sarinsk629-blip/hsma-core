// HSMA :: test_step79 - P15 (DEF-432): the EXTERNAL-PROOF parser's
// transcript-dimension law + the malformed-proof fuzz wall.
//
// The external audit's CRITICAL P15 finding, independently confirmed: the
// P14 parser resized its transcript vectors from the UNTRUSTED tnv before
// any check tied it to the shape — a ~213-byte malformed proof declaring
// tnv = 0xFFFFFFFF demanded ~687 GB of allocation (claims 128 GiB + evals
// 384 GiB + r 128 GiB) and could OOM-kill the verifier. The trailing-byte
// check fired only AFTER the allocations.
//
// THE LAW now pinned here (include/hsma/proofserde.hpp):
//   [derivation]  the transcript round count is DERIVED from the shape:
//                 tnv == kdim(inner) (ceil(log2(inner)) rounds of the
//                 degree-2 sum-check); the opening's onv == tnv.
//   [degree]      the sum-check degree IS 2: td == 2, od == 2.
//   [depth cap]   expect_nv <= 24 (belt over braces).
//   [length]      the blob length is bounded BEFORE the T vectors allocate,
//                 then made an EXACT pure function of the dims:
//                 len == 221 + 32*(5*tnv + 4*onv + 6). Any residue is a
//                 truncation or a malleability — refused either way.
//   [wire size]   the ingestion layer refuses a proof blob over 1 MiB
//                 (defense in depth; the legal size at n=256 is ~2.9 KB).
//
// The fuzz wall below throws every malformed class at the parser and pins
// the refusal; the FIRST block pins that an HONEST prover's blob still
// parses, verifies, and matches the length law exactly — the wall kills
// malformed inputs, not the wire format.
#include <hsma/explorer.hpp>
#include <hsma/pouw.hpp>
#include <hsma/pouw/gemm_backend.hpp>
#include <hsma/proofserde.hpp>
#include <hsma/fe.hpp>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
using namespace hsma;

static int fails = 0;
#define CHECK(cond, msg) do { if (!(cond)) { \
    std::printf("FAIL: %s (line %d)\n", msg, __LINE__); ++fails; } } while (0)

static void put_u32(std::vector<std::uint8_t>& b, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) b.push_back((std::uint8_t)(v >> (8 * i)));
}
static void put_fe(std::vector<std::uint8_t>& b, const fp::fe& x) {
    std::uint8_t ob[32];
    fp::fe_to_le_bytes(x, reinterpret_cast<std::byte*>(ob));
    b.insert(b.end(), ob, ob + 32);
}
// a minimal WELL-FORMED header skeleton for the fuzzer: version + dims +
// six canonical fe + a caller-controlled (tnv, td)
static std::vector<std::uint8_t> skeleton(unsigned rows, unsigned cols, unsigned inner,
                                          std::uint32_t tnv, std::uint32_t td,
                                          std::size_t tail_bytes) {
    std::vector<std::uint8_t> b;
    b.push_back(proofserde::VERSION);
    put_u32(b, rows); put_u32(b, cols); put_u32(b, inner);
    for (int i = 0; i < 6; ++i) put_fe(b, fp::fe_from_u64((std::uint64_t)i + 1));
    put_u32(b, tnv); put_u32(b, td);
    b.resize(b.size() + tail_bytes, 0xAB);
    return b;
}
static bool refuses_with(const std::vector<std::uint8_t>& blob, const char* needle,
                         std::string* err_out = nullptr) {
    const auto pr = proofserde::parse_gemm_proof_v2(blob);
    if (err_out && pr.error) *err_out = pr.error;
    return !pr.ok && pr.error && std::strstr(pr.error, needle) != nullptr;
}

int main() {
    std::printf("== step79: P15 proof-parser law + fuzz wall (DEF-432) ==\n");

    // ---------- S0: the HONEST wire format survives the wall ----------
    {
        const unsigned n = 8;   // kdim(8) = 3
        std::vector<fp::fe> A((std::size_t)n * n), B((std::size_t)n * n), C((std::size_t)n * n);
        for (unsigned k = 0; k < n * n; ++k) { A[k] = fp::fe_from_u64(k + 1); B[k] = fp::fe_from_u64(2 * k + 3); }
        pouw::gemm(A.data(), B.data(), C.data(), n);
        const auto P = pouw::prove_gemm_v2(A, B, C, n, n, n);
        const auto blob = proofserde::serialize_gemm_proof_v2(P);
        // THE LENGTH LAW pinned against a real prover's output:
        // len == 221 + 32*(5*tnv + 4*onv + 6) with tnv = onv = kdim(8) = 3
        const std::uint64_t expect = 221ull + 32ull * (5ull * 3 + 4ull * 3 + 6ull);
        CHECK(blob.size() == expect,
              "the length law matches a REAL prover's wire output exactly (221 + 32*(5*3+4*3+6))");
        const auto pr = proofserde::parse_gemm_proof_v2(blob);
        CHECK(pr.ok, "an honest prover's blob parses");
        if (pr.ok) {
            CHECK(pouw::verify_gemm_v2(pr.P, A, B, C),
                  "the parsed honest proof verifies (the wall does not break the wire format)");
            CHECK(pr.P.T.nv == 3 && pr.P.T.d == 2 && pr.P.O.nv == 3 && pr.P.O.d == 2,
                  "the parsed transcript carries the derived dims (nv=3, d=2)");
        }
        // the honest blob tampered in ONE commitment byte: parses-or-refuses,
        // but must NEVER verify
        std::vector<std::uint8_t> tam = blob;
        tam[20] ^= 0x80;   // inside comA's canonical bytes
        const auto pr2 = proofserde::parse_gemm_proof_v2(tam);
        const bool never_verifies = !pr2.ok || !pouw::verify_gemm_v2(pr2.P, A, B, C);
        CHECK(never_verifies, "a one-byte-tampered honest blob NEVER verifies");
    }

    // ---------- S1: the CRITICAL finding — extreme tnv ----------
    {
        std::string err;
        const auto blob = skeleton(8, 8, 8, 0xFFFFFFFFu, 2, 8);
        CHECK(refuses_with(blob, "DEF-432", &err),
              "the CRITICAL blob (tnv=0xFFFFFFFF, ~213 B demanding ~687 GB) is refused");
        CHECK(err.find("inconsistent with the declared shape") != std::string::npos,
              "the refusal NAMES the transcript-dimension law");
        // the refusal happened at the dimension law — BEFORE any resize of a
        // 2^32-element vector (structural: the law precedes the resizes)
    }

    // ---------- S2: tnv off-by-one both directions ----------
    {
        CHECK(refuses_with(skeleton(8, 8, 8, 4, 2, 8), "DEF-432"),
              "tnv = expected+1 is refused (not the shape's ceil(log2(inner)))");
        CHECK(refuses_with(skeleton(8, 8, 8, 2, 2, 8), "DEF-432"),
              "tnv = expected-1 is refused");
        CHECK(refuses_with(skeleton(8, 8, 8, 0, 2, 8), "DEF-432"),
              "tnv = 0 is refused for inner=8");
    }

    // ---------- S3: the degree law ----------
    {
        CHECK(refuses_with(skeleton(8, 8, 8, 3, 1, 8), "DEF-432"),
              "a degree-1 transcript is refused (the sum-check degree IS 2)");
        CHECK(refuses_with(skeleton(8, 8, 8, 3, 7, 8), "DEF-432"),
              "a degree-7 transcript is refused");
    }

    // ---------- S4: the length laws ----------
    {
        const unsigned n = 8;
        std::vector<fp::fe> A((std::size_t)n * n), B((std::size_t)n * n), C((std::size_t)n * n);
        for (unsigned k = 0; k < n * n; ++k) { A[k] = fp::fe_from_u64(k + 1); B[k] = fp::fe_from_u64(2 * k + 3); }
        pouw::gemm(A.data(), B.data(), C.data(), n);
        const auto blob = proofserde::serialize_gemm_proof_v2(pouw::prove_gemm_v2(A, B, C, n, n, n));
        std::vector<std::uint8_t> short1(blob.begin(), blob.end() - 1);
        CHECK(!proofserde::parse_gemm_proof_v2(short1).ok,
              "one byte short is refused (truncation)");
        std::vector<std::uint8_t> extra = blob;
        extra.push_back(0x00);
        CHECK(!proofserde::parse_gemm_proof_v2(extra).ok,
              "one trailing byte is refused (the length is a pure function of the shape)");
        std::vector<std::uint8_t> big = blob;
        big.resize(big.size() + 4096, 0x11);
        CHECK(!proofserde::parse_gemm_proof_v2(big).ok,
              "a 4 KB residue is refused");
        // a length OUTSIDE the [len_min, len_max] window with a valid tnv
        // cannot reach the T-vector resizes (checked before them)
        CHECK(refuses_with(skeleton(8, 8, 8, 3, 2, 4), "DEF-432"),
              "a short tail inside a valid header is refused by the length window");
    }

    // ---------- S5: non-canonical field elements ----------
    {
        std::vector<std::uint8_t> b;
        b.push_back(proofserde::VERSION);
        put_u32(b, 8); put_u32(b, 8); put_u32(b, 8);
        for (int i = 0; i < 5; ++i) put_fe(b, fp::fe_from_u64(i + 1));
        for (int i = 0; i < 32; ++i) b.push_back(0xFF);   // p <= all-ones: non-canonical
        put_u32(b, 3); put_u32(b, 2);
        b.resize(b.size() + 8, 0);
        // the commitments are read BEFORE the transcript law, so a
        // non-canonical fe surfaces as the commitment-read refusal
        CHECK(refuses_with(b, "truncated commitments"),
              "a non-canonical commitment fe is refused at parse (the commitment read)");
    }

    // ---------- S6: the version gate ----------
    {
        auto b = skeleton(8, 8, 8, 3, 2, 8);
        b[0] = 99;
        CHECK(refuses_with(b, "version"), "a wrong version byte is refused");
    }

    // ---------- S7: the dims gates ----------
    {
        CHECK(refuses_with(skeleton(16384, 16384, 16384, 14, 2, 8), "DEF-432"),
              "huge plausible-looking dims die at the transcript-dimension law");
        CHECK(refuses_with(skeleton(0, 8, 8, 0, 2, 8), "implausible dims"),
              "rows=0 dies at the dims gate");
        CHECK(refuses_with(skeleton(65536, 65536, 65536, 16, 2, 8), "implausible dims"),
              "dims overflowing the 2^28 product bound die at the dims gate");
    }

    // ---------- S8: the honest-formats consistency ----------
    {
        // the serialize/parse round trip is stable under repetition
        const unsigned n = 8;
        std::vector<fp::fe> A((std::size_t)n * n), B((std::size_t)n * n), C((std::size_t)n * n);
        for (unsigned k = 0; k < n * n; ++k) { A[k] = fp::fe_from_u64(k + 7); B[k] = fp::fe_from_u64(3 * k + 1); }
        pouw::gemm(A.data(), B.data(), C.data(), n);
        const auto blob = proofserde::serialize_gemm_proof_v2(pouw::prove_gemm_v2(A, B, C, n, n, n));
        const auto p1 = proofserde::parse_gemm_proof_v2(blob);
        const auto p2 = proofserde::parse_gemm_proof_v2(blob);
        CHECK(p1.ok && p2.ok
              && p1.P.claim.l == p2.P.claim.l && p1.P.gamma.l == p2.P.gamma.l,
              "the parse is deterministic (two parses agree field for field)");
    }

    if (fails == 0) std::printf("step79: ALL PASS\n");
    else std::printf("step79: %d FAILURES\n", fails);
    return fails == 0 ? 0 : 1;
}
