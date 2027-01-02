// ═══════════════════════════════════════════════════════════════════════════
//  HSMA :: sha256.hpp — FIPS-180-4 SHA-256 (compact, allocation-free)
//  Doctrinal note: the K-constant table below is part of the ALGORITHM'S
//  SPECIFIED IDENTITY (FIPS-180), not a protocol-selected parameter — hence
//  outside DEC-102's transcription ban, which governs curve/hash-instance
//  selections. Everything HSMA *chooses* is still generator-derived.
// ═══════════════════════════════════════════════════════════════════════════
#pragma once
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <algorithm>
#include <cstdint>
// HSMA_HAVE_SHA_NI: the x86-64 SHA extensions (Intel Ice Lake+/Zen+, AMD Zen+):
// a hardware SHA-256 block transform. Runtime-dispatched, never assumed.
#if (defined(__x86_64__) || defined(_M_X64)) && !defined(HSMA_NO_SHA_NI)
#define HSMA_HAVE_SHA_NI 1
#include <immintrin.h>
#if defined(__GNUC__) || defined(__clang__)
#include <cpuid.h>
#endif
#endif

namespace hsma::digest {

#ifdef HSMA_HAVE_SHA_NI
inline void sha256_block_ni(std::uint32_t state[8], const std::uint8_t* block) noexcept;
inline bool sha_ni_available() noexcept;
// DEF-477: the hardware transform is used only when it is MEASURED to be the faster
// path on this machine (see sha256_hw_faster). `g_sha_ni_force` bypasses the
// measurement so a test can exercise the hardware path on any CPU that has it.
inline bool sha256_hw_faster() noexcept;
inline bool g_sha_ni_force = false;
// the explicit switch (default ON when the CPU has it): the conformance test
// flips it to cross-check the two block transforms in one process.
inline bool g_sha_ni_enabled = true;
#endif

class Sha256 {
public:
    // the FIPS-180-4 round constants (shared by the portable and the hardware path)
    static constexpr std::uint32_t K[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,
        0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
        0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,
        0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,
        0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
        0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,
        0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,
        0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
        0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    Sha256() noexcept { reset(); }
    void reset() noexcept {
        h_ = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
              0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
        len_ = 0; blen_ = 0;
    }
    void update(const std::uint8_t* d, std::size_t n) noexcept {
        len_ += n;
        while (n) {
            const std::size_t take = (64 - blen_) < n ? (64 - blen_) : n;
            std::memcpy(buf_.data() + blen_, d, take);
            blen_ += take; d += take; n -= take;
            if (blen_ == 64) { compress(buf_.data()); blen_ = 0; }
        }
    }
    void finish(std::uint8_t out[32]) noexcept {
        const std::uint64_t bits = len_ * 8;
        const std::uint8_t one = 0x80, zero = 0x00;
        update(&one, 1);
        while (blen_ != 56) update(&zero, 1);
        std::uint8_t lb[8];
        for (int i = 0; i < 8; ++i) lb[i] = (std::uint8_t)(bits >> (56 - 8*i));
        len_ -= 9 + (0);                    // length bytes bypass counter: manual feed
        blen_ = 56;                          // buffer positioned; append directly
        std::memcpy(buf_.data() + 56, lb, 8);
        compress(buf_.data());
        blen_ = 0;
        for (int i = 0; i < 8; ++i)
            for (int j = 0; j < 4; ++j)
                out[4*i+j] = (std::uint8_t)(h_[i] >> (24 - 8*j));
    }
private:
    static std::uint32_t rotr(std::uint32_t x, int n) noexcept {
        return (x >> n) | (x << (32 - n));
    }
    void compress(const std::uint8_t* p) noexcept {
#ifdef HSMA_HAVE_SHA_NI
        if (g_sha_ni_enabled && sha_ni_available() && (g_sha_ni_force || sha256_hw_faster())) {
            sha256_block_ni(h_.data(), p); return;
        }
#endif
        compress_portable(p);
    }
    void compress_portable(const std::uint8_t* p) noexcept {
        std::uint32_t w[64];
        for (int i = 0; i < 16; ++i)
            w[i] = (std::uint32_t)p[4*i]<<24 | (std::uint32_t)p[4*i+1]<<16
                 | (std::uint32_t)p[4*i+2]<<8  | (std::uint32_t)p[4*i+3];
        for (int i = 16; i < 64; ++i) {
            const std::uint32_t s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15]>>3);
            const std::uint32_t s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19)  ^ (w[i-2]>>10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        std::uint32_t a=h_[0],b=h_[1],c=h_[2],dd=h_[3],
                      e=h_[4],f=h_[5],g=h_[6],hh=h_[7];
        for (int i = 0; i < 64; ++i) {
            const std::uint32_t S1 = rotr(e,6)^rotr(e,11)^rotr(e,25);
            const std::uint32_t ch = (e&f)^(~e&g);
            const std::uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            const std::uint32_t S0 = rotr(a,2)^rotr(a,13)^rotr(a,22);
            const std::uint32_t mj = (a&b)^(a&c)^(b&c);
            const std::uint32_t t2 = S0 + mj;
            hh=g; g=f; f=e; e=dd+t1; dd=c; c=b; b=a; a=t1+t2;
        }
        h_[0]+=a; h_[1]+=b; h_[2]+=c; h_[3]+=dd;
        h_[4]+=e; h_[5]+=f; h_[6]+=g; h_[7]+=hh;
    }
    std::array<std::uint32_t,8> h_{};
    std::array<std::uint8_t,64> buf_{};
    std::uint64_t len_ = 0;
    std::size_t   blen_ = 0;
};

#ifdef HSMA_HAVE_SHA_NI
// P23 (DEF-466): the hardware block transform. Same function, different
// instructions — the digest is bit-identical to the portable path (the
// conformance test cross-checks both on every length class). Chosen at RUN
// TIME from the CPUID SHA bit; a CPU without it never reaches this code.
__attribute__((target("sha,sse4.1")))
inline void sha256_block_ni(std::uint32_t state[8], const std::uint8_t* block) noexcept {
    __m128i st0, st1, msg, tmp, t[4], abef_save, cdgh_save;
    const __m128i mask = _mm_set_epi64x(0x0c0d0e0f08090a0bLL, 0x0405060700010203LL);
    tmp  = _mm_loadu_si128((const __m128i*)state);
    st1  = _mm_loadu_si128((const __m128i*)(state + 4));
    tmp  = _mm_shuffle_epi32(tmp, 0xB1);
    st1  = _mm_shuffle_epi32(st1, 0x1B);
    st0  = _mm_alignr_epi8(tmp, st1, 8);
    st1  = _mm_blend_epi16(st1, tmp, 0xF0);
    abef_save = st0; cdgh_save = st1;
    for (int g = 0; g < 16; ++g) {
        const int cur = g & 3;
        if (g < 4) t[g] = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(block + 16 * g)), mask);
        msg = _mm_add_epi32(t[cur], _mm_set_epi32(Sha256::K[4*g+3], Sha256::K[4*g+2], Sha256::K[4*g+1], Sha256::K[4*g]));
        st1 = _mm_sha256rnds2_epu32(st1, st0, msg);
        if (g >= 3) {
            const __m128i part = _mm_alignr_epi8(t[cur], t[(cur + 3) & 3], 4);
            t[(cur + 1) & 3] = _mm_add_epi32(t[(cur + 1) & 3], part);
            if (g < 15) t[(cur + 1) & 3] = _mm_sha256msg2_epu32(t[(cur + 1) & 3], t[cur]);
        }
        if (g >= 1 && g <= 12) t[(cur + 3) & 3] = _mm_sha256msg1_epu32(t[(cur + 3) & 3], t[cur]);
        msg = _mm_shuffle_epi32(msg, 0x0E);
        st0 = _mm_sha256rnds2_epu32(st0, st1, msg);
    }
    st0 = _mm_add_epi32(st0, abef_save);
    st1 = _mm_add_epi32(st1, cdgh_save);
    tmp = _mm_shuffle_epi32(st0, 0x1B);
    st1 = _mm_shuffle_epi32(st1, 0xB1);
    st0 = _mm_blend_epi16(tmp, st1, 0xF0);
    st1 = _mm_alignr_epi8(st1, tmp, 8);
    _mm_storeu_si128((__m128i*)state, st0);
    _mm_storeu_si128((__m128i*)(state + 4), st1);
}
#endif

inline bool sha_ni_available() noexcept {
#if defined(HSMA_HAVE_SHA_NI) && (defined(__GNUC__) || defined(__clang__))
    static const bool ok = [] {
        unsigned eax = 0, ebx = 0, ecx = 0, edx = 0;
        if (!__get_cpuid(1, &eax, &ebx, &ecx, &edx)) return false;
        const bool sse41 = (ecx & (1u << 19)) != 0;
        if (!__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) return false;
        const bool sha = (ebx & (1u << 29)) != 0;
        return sha && sse41;
    }();
    return ok;
#else
    return false;
#endif
}

// DEF-477: pick the block transform by MEASUREMENT, not by the CPUID bit.
// The bit says the instructions exist; it does not say they are fast. MEASURED on
// the gate's Intel Xeon 6975P-C hosts: the SHA extensions run at 9-11 MB/s there
// against 296 MB/s for the portable transform — 30x SLOWER — while on the AMD
// EPYC hosts they run at about 1,250 MB/s. Choosing by the bit made every run that
// landed on such a host fold 15x slower (2,311 ms per fold, 2,300 of them hashing)
// and fail its window. Both transforms compute the same function, so the faster
// one is always the right one. Measured once per process on 16 KiB per path, best
// of three; a few hundred microseconds in total.
inline bool sha256_hw_faster() noexcept {
#ifdef HSMA_HAVE_SHA_NI
    static const bool faster = [] {
        if (!sha_ni_available()) return false;
        std::uint8_t buf[64 * 256];
        for (std::size_t i = 0; i < sizeof buf; ++i) buf[i] = (std::uint8_t)(i * 131 + 7);
        // integer nanoseconds only (DEC-090: the numeric core stays float-free)
        std::int64_t best_hw = INT64_MAX, best_portable = INT64_MAX;
        const auto ns = [](std::chrono::steady_clock::duration d) {
            return std::chrono::duration_cast<std::chrono::nanoseconds>(d).count(); };
        for (int rep = 0; rep < 3; ++rep) {
            {   std::uint32_t st[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                                       0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
                const auto t0 = std::chrono::steady_clock::now();
                for (std::size_t off = 0; off < sizeof buf; off += 64) sha256_block_ni(st, buf + off);
                best_hw = std::min(best_hw, ns(std::chrono::steady_clock::now() - t0));
                if (st[0] == 0xdeadbeefu) return false;
            }
            {   // the portable path through the public interface with the hardware path
                // switched off: the dispatch then never consults this measurement
                struct Save { bool v; ~Save() { g_sha_ni_enabled = v; } } save{g_sha_ni_enabled};
                g_sha_ni_enabled = false;
                Sha256 c; std::uint8_t d[32];
                const auto t0 = std::chrono::steady_clock::now();
                c.update(buf, sizeof buf); c.finish(d);
                best_portable = std::min(best_portable, ns(std::chrono::steady_clock::now() - t0));
                if (d[0] == 0xfeu && d[1] == 0xedu) return false;
            }
        }
        return best_hw < best_portable;
    }();
    return faster;
#else
    return false;
#endif
}

inline void sha256(const std::uint8_t* d, std::size_t n, std::uint8_t out[32]) noexcept {
    Sha256 c; c.update(d, n); c.finish(out);
}

} // namespace hsma::digest
