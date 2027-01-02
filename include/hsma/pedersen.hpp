// HSMA :: pedersen.hpp - P1-09 (GAP-05 Layer 1, DEC-227), bases v2 (DEF-480).
// Dual-layer PCS, Layer 1: homomorphic Pedersen accumulators over the Pasta cycle.
// PedP: Pallas points (g1p); scalars = F_q canonical limbs (Pallas order = q).
// PedV: Vesta points (g2v);  scalars = F_p canonical limbs (Vesta order  = p).
// The 2-cycle property makes the scalar domains EXACT: no reduction, no
// cross-field collision risk (CA-R117 honored by construction).
// Base derivation v2 (h2c.hpp): H_i = HashToCurve("HSMA_PEDERSEN2_<CURVE>_H<i>")
// — try-and-increment on x with Tonelli–Shanks; the discrete log of H_i with
// respect to G is unknown to everyone. Golden-pinned: attempt count + point.
//   v1 (until 2027-01-02) derived H_i = [sha256(label) mod n] * G — a PUBLIC
//   scalar times the generator, so every base's discrete log was public and the
//   commitments were not binding (the external review's finding 4).
// Homomorphism: C(a,r1) + C(b,r2) = C(a+b, r1+r2)  (scalars mod the order).
// HONEST BOUNDARY: the opening proof is the WHIR-class wrap (P1-10, Layer 2);
// this layer supplies binding (hash-to-curve, unknown discrete logs) +
// homomorphism. It does NOT hide: the node's blinding rho is a public label
// (cfold_live.hpp) and every committed value is public.
#pragma once
#include <hsma/g1p.hpp>
#include <hsma/g2v.hpp>
#include <hsma/h2c.hpp>
#include <hsma/sha256.hpp>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace hsma::pedutil {
// 32 LE bytes -> scalar < ORDER. digest < 2^256, ORDER > 2^254.9, so at most
// 2 conditional subtracts; the loop is bounded at 4 with a trip-check.
inline bool scalar_from_digest(const std::uint8_t dg[32],
                               const std::uint64_t ORDER[4],
                               std::uint64_t out[4]) noexcept {
    for (int i = 0; i < 4; ++i) {
        out[i] = 0;
        for (int j = 0; j < 8; ++j) out[i] |= (std::uint64_t)dg[8*i + j] << (8*j);
    }
    for (int t = 0; t < 4; ++t) {
        bool geq = true;
        for (int i = 3; i >= 0; --i)
            if (out[i] != ORDER[i]) { geq = out[i] > ORDER[i]; break; }
        if (!geq) return true;
        std::uint64_t borrow = 0;
        for (int i = 0; i < 4; ++i) {
            std::uint64_t bi = ORDER[i] + borrow;
            if (out[i] >= bi) { out[i] -= bi; borrow = 0; }
            else { out[i] -= bi; borrow = 1; }
        }
        if (t == 3) return false;   // would need a 5th pass: malformed input
    }
    return true;
}
} // namespace hsma::pedutil

namespace hsma::pedp {
using g1p::PtP;
// the label of base i on the Pallas curve
inline void base_label(char* buf, std::size_t cap, unsigned i) noexcept {
    std::snprintf(buf, cap, "HSMA_PEDERSEN2_PALLAS_H%u", i);
}
// the derivation with its attempt count (the goldens pin both)
inline bool base_h_at(unsigned i, PtP& out, unsigned& attempt) noexcept {
    char label[48];
    base_label(label, sizeof label, i);
    return h2c::derive<h2c::FpOps, PtP>(label, out, attempt, 256,
        [](const fp::fe& x, const fp::fe& y) noexcept { return g1p::from_affine(x, y); });
}
// the base point H_i (cached for the first 64 indices: the node's fold commits 16
// positions per entry)
inline PtP base_h(unsigned i, const std::uint64_t /*ORDER*/[4]) noexcept {
    static thread_local std::array<PtP, 64> cache{};
    static thread_local std::array<bool, 64> valid{};
    if (i < 64 && valid[i]) return cache[i];
    PtP P{}; unsigned att = 0;
    if (!base_h_at(i, P, att)) {                   // unreachable: probability 2^-105
        std::fprintf(stderr, "FATAL: hash-to-curve found no Pallas base for index %u — kernel defect\n", i);
        std::exit(1);
    }
    if (i < 64) { cache[i] = P; valid[i] = true; }
    return P;
}
inline PtP commit(const std::uint64_t m[8][4], const std::uint64_t r[4],
                  const std::uint64_t ORDER[4]) noexcept {
    PtP C = g1p::Vmul(g1p::generator(), r);
    for (unsigned i = 0; i < 8; ++i)
        C = g1p::Vadd(C, g1p::Vmul(base_h(i, ORDER), m[i]));
    return C;
}
} // namespace hsma::pedp

namespace hsma::pedv {
using g2v::PtV;
inline void base_label(char* buf, std::size_t cap, unsigned i) noexcept {
    std::snprintf(buf, cap, "HSMA_PEDERSEN2_VESTA_H%u", i);
}
// the derivation with its attempt count (the goldens pin both)
inline bool base_h_at(unsigned i, PtV& out, unsigned& attempt) noexcept {
    char label[48];
    base_label(label, sizeof label, i);
    return h2c::derive<h2c::FqOps, PtV>(label, out, attempt, 256,
        [](const fq::fev& x, const fq::fev& y) noexcept { return g2v::from_affine(x, y); });
}
// the base point H_i (cached for the first 64 indices: the node's fold commits 16
// positions per entry). The ORDER argument is kept for source compatibility; the
// base field is fixed by the curve.
inline PtV base_h(unsigned i, const std::uint64_t /*ORDER*/[4]) noexcept {
    static thread_local std::array<PtV, 64> cache{};
    static thread_local std::array<bool, 64> valid{};
    if (i < 64 && valid[i]) return cache[i];
    PtV P{}; unsigned att = 0;
    if (!base_h_at(i, P, att)) {                   // unreachable: probability 2^-105
        std::fprintf(stderr, "FATAL: hash-to-curve found no Vesta base for index %u — kernel defect\n", i);
        std::exit(1);
    }
    if (i < 64) { cache[i] = P; valid[i] = true; }
    return P;
}
inline PtV commit(const std::uint64_t m[8][4], const std::uint64_t r[4],
                  const std::uint64_t ORDER[4]) noexcept {
    PtV C = g2v::Vmul(g2v::generator(), r);
    for (unsigned i = 0; i < 8; ++i)
        C = g2v::Vadd(C, g2v::Vmul(base_h(i, ORDER), m[i]));
    return C;
}

// P1-19 (DEC-263): vector commitment with PER-POSITION distinct bases.
// CA-R187: the 8-base batch commit repeats h_j every 8 positions - for
// n > 8, a delta at position i and -delta at position i+8 (same base)
// commits identically (kernel shift; demonstrated in p19probe [P3-forge]).
// Distinct bases per position close the kernel: forgery requires a
// multi-base representation break (DLP-hard — binding, DEF-480).
inline PtV commit_vec(const std::vector<fp::fe>& v, const std::uint64_t r[4],
                      const std::uint64_t ORDER[4]) noexcept {
    PtV C = g2v::Vmul(g2v::generator(), r);
    for (unsigned k = 0; k < v.size(); ++k)
        C = g2v::Vadd(C, g2v::Vmul(base_h(k, ORDER), v[k].l.data()));
    return C;
}
} // namespace hsma::pedv
