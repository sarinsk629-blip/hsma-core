#pragma once
// HSMA :: proofserde.hpp - P14 (CA-R405): the EXTERNAL-PROOF transport.
//
// verify_gemm_v2 required the verifier to hold its own recomputed arrays;
// the external-proof mode instead carries the WORKER's proof over the wire
// so an independent verifier can run the FULL v2 chain (commitment
// cross-checks, FS recompute, sum-check identity, at-point opening,
// witness fold) on the DELIVERED arrays — without ever performing the n^3
// multiply. THIS header owns the exact wire law for that transport:
//
//   proofserde v1 (one contiguous little-endian blob):
//     u8  0x01                              the format version
//     u32 rows, cols, inner                 (LE)
//     fe  comA comB comC gamma delta claim  (6 x 32B canonical LE)
//     u32 T.nv, T.d
//     (T.nv+1) fe  T.claims
//     T.nv x 3 fe  T.evals
//     T.nv      fe  T.r
//     fe  T.fa, T.fb
//     u32 O.nv, O.d
//     (O.nv+1) fe  O.claims
//     O.nv x 3 fe  O.evals
//     fe  O.fa, O.fb
//
// The parser is FAIL-CLOSED: a wrong version, a truncated buffer, a
// non-canonical field element, or a size inconsistent with (nv, d) is a
// parse refusal — the caller marks the work FAILED and nothing settles.
// Honest boundary (stated, not blurred): the wire size is the full
// transcript (~2.5 KB at n=65), NOT the 512 B structural sizeof(GemmProofV2)
// the benchmark reports; CA-R400 discipline — both numbers are named in the
// receipt, never conflated.

#include <hsma/pouw.hpp>
#include <hsma/fe.hpp>
#include <cstdint>
#include <cstring>
#include <vector>

namespace hsma::proofserde {

inline constexpr std::uint8_t VERSION = 1;

// ---- append helpers -------------------------------------------------------
inline void put_u8(std::vector<std::uint8_t>& b, std::uint8_t v) { b.push_back(v); }
inline void put_u32(std::vector<std::uint8_t>& b, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) b.push_back((std::uint8_t)(v >> (8 * i)));
}
inline void put_fe(std::vector<std::uint8_t>& b, const fp::fe& x) {
    std::uint8_t ob[32];
    fp::fe_to_le_bytes(x, reinterpret_cast<std::byte*>(ob));
    b.insert(b.end(), ob, ob + 32);
}

// ---- serialize -------------------------------------------------------------
inline std::vector<std::uint8_t> serialize_gemm_proof_v2(const pouw::GemmProofV2& P) {
    std::vector<std::uint8_t> b;
    b.reserve(2048);
    put_u8(b, VERSION);
    put_u32(b, P.rows); put_u32(b, P.cols); put_u32(b, P.inner);
    put_fe(b, P.comA); put_fe(b, P.comB); put_fe(b, P.comC);
    put_fe(b, P.gamma); put_fe(b, P.delta); put_fe(b, P.claim);
    put_u32(b, (std::uint32_t)P.T.nv); put_u32(b, (std::uint32_t)P.T.d);
    for (const auto& c : P.T.claims) put_fe(b, c);
    for (const auto& e : P.T.evals) { put_fe(b, e[0]); put_fe(b, e[1]); put_fe(b, e[2]); }
    for (const auto& r : P.T.r) put_fe(b, r);
    put_fe(b, P.T.fa); put_fe(b, P.T.fb);
    put_u32(b, (std::uint32_t)P.O.nv); put_u32(b, (std::uint32_t)P.O.d);
    for (const auto& c : P.O.claims) put_fe(b, c);
    for (const auto& e : P.O.evals) { put_fe(b, e[0]); put_fe(b, e[1]); put_fe(b, e[2]); }
    put_fe(b, P.O.fa); put_fe(b, P.O.fb);
    return b;
}

// ---- parse (fail-closed) ---------------------------------------------------
struct ParseResult {
    bool ok = false;
    pouw::GemmProofV2 P{};
    const char* error = nullptr;   // nullptr when ok; a stable literal otherwise
};

struct Reader {
    const std::uint8_t* p;
    std::size_t n;
    std::size_t off = 0;
    bool take_u8(std::uint8_t& v) {
        if (off + 1 > n) return false;
        v = p[off++];
        return true;
    }
    bool take_u32(std::uint32_t& v) {
        if (off + 4 > n) return false;
        v = 0;
        for (int i = 0; i < 4; ++i) v |= (std::uint32_t)p[off + i] << (8 * i);
        off += 4;
        return true;
    }
    bool take_fe(fp::fe& v) {
        if (off + 32 > n) return false;
        const auto r = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(p + off));
        if (!r.ok) return false;
        v = r.value;
        off += 32;
        return true;
    }
};

inline ParseResult parse_gemm_proof_v2(const std::uint8_t* data, std::size_t len) {
    ParseResult out{};
    if (len < 1) { out.error = "empty proof blob"; return out; }
    Reader R{data, len};
    std::uint8_t ver = 0;
    if (!R.take_u8(ver) || ver != VERSION) { out.error = "unsupported proof version"; return out; }
    std::uint32_t rows = 0, cols = 0, inner = 0;
    if (!R.take_u32(rows) || !R.take_u32(cols) || !R.take_u32(inner)) {
        out.error = "truncated dims"; return out;
    }
    // overflow-safe shape pre-check (the same law pouw::shape_ok enforces;
    // checked HERE so the vector sizes below are provably sane before alloc)
    if (rows == 0 || cols == 0 || inner == 0 ||
        (std::uint64_t)rows * inner > (std::uint64_t)1 << 28 ||
        (std::uint64_t)inner * cols > (std::uint64_t)1 << 28 ||
        (std::uint64_t)rows * cols > (std::uint64_t)1 << 28) {
        out.error = "implausible dims"; return out;
    }
    out.P.rows = rows; out.P.cols = cols; out.P.inner = inner;
    if (!R.take_fe(out.P.comA) || !R.take_fe(out.P.comB) || !R.take_fe(out.P.comC) ||
        !R.take_fe(out.P.gamma) || !R.take_fe(out.P.delta) || !R.take_fe(out.P.claim)) {
        out.error = "truncated commitments"; return out;
    }
    std::uint32_t tnv = 0, td = 0;
    if (!R.take_u32(tnv) || !R.take_u32(td) || (td != 1 && td != 2)) {
        out.error = "bad transcript header"; return out;
    }
    out.P.T.nv = tnv; out.P.T.d = td;
    out.P.T.claims.resize((std::size_t)tnv + 1);
    for (auto& c : out.P.T.claims) if (!R.take_fe(c)) { out.error = "truncated claims"; return out; }
    out.P.T.evals.resize(tnv);
    for (auto& e : out.P.T.evals)
        if (!R.take_fe(e[0]) || !R.take_fe(e[1]) || !R.take_fe(e[2])) {
            out.error = "truncated evals"; return out;
        }
    out.P.T.r.resize(tnv);
    for (auto& r : out.P.T.r) if (!R.take_fe(r)) { out.error = "truncated challenges"; return out; }
    if (!R.take_fe(out.P.T.fa) || !R.take_fe(out.P.T.fb)) {
        out.error = "truncated transcript tail"; return out;
    }
    std::uint32_t onv = 0, od = 0;
    if (!R.take_u32(onv) || !R.take_u32(od) || (od != 1 && od != 2) || onv != tnv) {
        out.error = "bad opening header"; return out;
    }
    out.P.O.nv = onv; out.P.O.d = od;
    out.P.O.claims.resize((std::size_t)onv + 1);
    for (auto& c : out.P.O.claims) if (!R.take_fe(c)) { out.error = "truncated opening claims"; return out; }
    out.P.O.evals.resize(onv);
    for (auto& e : out.P.O.evals)
        if (!R.take_fe(e[0]) || !R.take_fe(e[1]) || !R.take_fe(e[2])) {
            out.error = "truncated opening evals"; return out;
        }
    if (!R.take_fe(out.P.O.fa) || !R.take_fe(out.P.O.fb)) {
        out.error = "truncated opening tail"; return out;
    }
    if (R.off != len) { out.error = "trailing bytes after the proof"; return out; }
    out.ok = true;
    return out;
}

inline ParseResult parse_gemm_proof_v2(const std::vector<std::uint8_t>& blob) {
    return parse_gemm_proof_v2(blob.data(), blob.size());
}

} // namespace hsma::proofserde
