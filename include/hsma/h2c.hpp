// HSMA :: h2c.hpp — transparent hash-to-curve for the Pasta curves (DEF-480).
//
// THE DEFECT (external review, 2027-01-02): the Pedersen bases were
// H_i = [sha256(label_i) mod n] * G. The scalar is public, so the discrete
// log of every base with respect to G is public, and the "Pedersen"
// commitment C = [r]G + sum_k [m_k]H_k collapsed to [r + sum_k m_k*h_k]G — a
// commitment to ONE scalar. Anyone could move weight between positions and
// compensate in r: the commitments were not binding.
//
// THE LAW: a base is the image of its label under hash-to-curve — the first
// x-coordinate (try-and-increment, rejection-sampled into the base field)
// for which x^3 + 5 is a square, with the smaller of the two square roots
// as y. No scalar multiple of the generator is involved, so no one knows
// the discrete log of a base (the standard hash-to-curve assumption). The
// Pasta curves have cofactor 1, so every on-curve point is in the group; no
// subgroup check is needed. The square root is the codec's golden-tested
// Tonelli–Shanks (pcompress.hpp).
//
// Everything is derived from public constants; there is no trusted setup.
// The Python golden generator (scripts/gen/steps/step29.py) mirrors this law
// exactly: the goldens pin the attempt count and the point for every base.
// DEC-090: integers only.
#pragma once
#include <hsma/fe.hpp>
#include <hsma/fev.hpp>
#include <hsma/pcompress.hpp>
#include <hsma/poseidon.hpp>   // fp::fe_from_canonical_limbs (defined there)
#include <hsma/sha256.hpp>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace hsma::h2c {

// a < b on little-endian limbs
inline bool lt4(const std::uint64_t* a, const std::uint64_t* b) noexcept {
    for (int i = 3; i >= 0; --i)
        if (a[i] != b[i]) return a[i] < b[i];
    return false;
}
// r = a - b (a >= b assumed)
inline void sub4(std::uint64_t* r, const std::uint64_t* a, const std::uint64_t* b) noexcept {
    std::uint64_t borrow = 0;
    for (int i = 0; i < 4; ++i) {
        const std::uint64_t bi = b[i] + borrow;
        if (a[i] >= bi) { r[i] = a[i] - bi; borrow = 0; }
        else { r[i] = a[i] - bi; borrow = 1; }
    }
}

// ---- the two field policies ----
struct FpOps {
    using F = fp::fe;
    static F mul(const F& a, const F& b) noexcept { return fp::fe_mul(a, b); }
    static F add(const F& a, const F& b) noexcept { return fp::fe_add(a, b); }
    static bool is_zero(const F& a) noexcept { return fp::fe_is_zero(a); }
    static F from_u64(std::uint64_t v) noexcept { return fp::fe_from_u64(v); }
    static void to_limbs(const F& a, std::uint64_t out[4]) noexcept {
        const F c = fp::fe_to_canonical(a);
        for (int i = 0; i < 4; ++i) out[i] = c.l[(std::size_t)i];
    }
    static F from_limbs(const std::uint64_t in[4]) noexcept {
        std::array<std::uint64_t, 4> a{};
        for (int i = 0; i < 4; ++i) a[(std::size_t)i] = in[i];
        return fp::fe_from_canonical_limbs(a);
    }
    static bool from_le_bytes(const std::byte in[32], F& out) noexcept {
        const auto r = fp::fe_from_le_bytes(in);
        if (!r.ok) return false;
        out = r.value;
        return true;
    }
    static bool sqrt(const F& a, F& out) noexcept {
        const auto r = pcompress::fp_sqrt(a);
        out = r.v;
        return r.ok;
    }
    static const std::uint64_t* modulus() noexcept { return fp::MOD.data(); }
};
struct FqOps {
    using F = fq::fev;
    static F mul(const F& a, const F& b) noexcept { return fq::fev_mul(a, b); }
    static F add(const F& a, const F& b) noexcept { return fq::fev_add(a, b); }
    static bool is_zero(const F& a) noexcept { return fq::fev_is_zero(a); }
    static F from_u64(std::uint64_t v) noexcept { return fq::fev_from_u64(v); }
    static void to_limbs(const F& a, std::uint64_t out[4]) noexcept {
        const F c = fq::fev_to_canonical(a);
        for (int i = 0; i < 4; ++i) out[i] = c.l[(std::size_t)i];
    }
    static F from_limbs(const std::uint64_t in[4]) noexcept { return fq::fev_from_limbs_canonical(in).value; }
    static bool from_le_bytes(const std::byte in[32], F& out) noexcept {
        const auto r = fq::fev_from_le_bytes(in);
        if (!r.ok) return false;
        out = r.value;
        return true;
    }
    static bool sqrt(const F& a, F& out) noexcept {
        const auto r = pcompress::fev_sqrt(a);
        out = r.v;
        return r.ok;
    }
    static const std::uint64_t* modulus() noexcept { return fq::MOD.data(); }
};

// THE DERIVATION: label -> the first admissible x (rejection-sampled into the field,
// x^3 + 5 a non-zero square) -> the point (x, y) with y the smaller of its two roots.
// Returns false only if no attempt below the limit succeeds (probability 2^-limit).
template <class Ops, class Pt, class FromAffine>
inline bool derive(const char* label, Pt& out, unsigned& attempt_out, unsigned limit,
                   FromAffine from_affine) noexcept {
    using F = typename Ops::F;
    const std::size_t len = std::strlen(label);
    const F five = Ops::from_u64(5);
    for (unsigned attempt = 0; attempt < limit; ++attempt) {
        char buf[96];
        std::snprintf(buf, sizeof buf, "%s_%u", label, attempt);
        std::uint8_t dg[32];
        digest::sha256(reinterpret_cast<const std::uint8_t*>(buf), std::strlen(buf), dg);
        std::byte bb[32];
        for (int i = 0; i < 32; ++i) bb[i] = std::byte(dg[i]);
        F x{};
        if (!Ops::from_le_bytes(bb, x)) continue;          // rejection sampling: x < p
        F rhs = Ops::mul(Ops::mul(x, x), x);
        rhs = Ops::add(rhs, five);
        F y{};
        if (!Ops::sqrt(rhs, y) || Ops::is_zero(y)) continue;   // y == 0: a point of order 2
        std::uint64_t yc[4], neg[4];
        Ops::to_limbs(y, yc);
        sub4(neg, Ops::modulus(), yc);                    // p - y  (y != 0, so no borrow)
        if (lt4(neg, yc)) y = Ops::from_limbs(neg);       // the canonical branch
        out = from_affine(x, y);
        attempt_out = attempt;
        return true;
    }
    return false;
}

} // namespace hsma::h2c
