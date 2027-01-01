// HSMA :: test_step88 - P23 (DEF-463 / DEF-466): THE VERIFIER'S COST WORK IS
// BIT-IDENTICAL AFTER TWO CHANGES.
//   [S1] the hardware SHA-256 block transform (x86 SHA-NI, runtime-dispatched)
//        agrees with the portable transform on the FIPS vectors and on random
//        inputs of every padding class (skipped, loudly, on a CPU without it)
//   [S2] the P20 golden sha2 commitment vector still holds (receipts/golden_vectors.json)
//   [S3] a large commitment is the SAME value with the hardware path on and off
//   [S4] claim_from_C (row sums, then the gamma fold: n^2 multiplies) equals the
//        historical double loop (2 n^2 multiplies) on random matrices, square
//        and rectangular
//   [S5] prove/verify round trips under both challenge laws after the changes
#include <hsma/pouw.hpp>
#include <hsma/pouw/gemm_backend.hpp>
#include <hsma/sha256.hpp>
#include <cstdio>
#include <cstring>
#include <random>
#include <vector>
using namespace hsma;

static int fails = 0;
#define CHECK(cond, msg) do { if (!(cond)) { \
    std::printf("FAIL: %s (line %d)\n", msg, __LINE__); ++fails; } } while (0)

static std::vector<fp::fe> mat(unsigned rows, unsigned cols, unsigned seed) {
    std::vector<fp::fe> m;
    std::uint64_t h = seed * 2654435761ull + 12345;
    for (std::size_t i = 0; i < (std::size_t)rows * cols; ++i) {
        h = h * 6364136223846793005ull + 1442695040888963407ull;
        m.push_back(fp::fe_from_u64((h >> 20) & 0xFFFFFull));
    }
    return m;
}
// canonical integer, big-endian hex (the golden_vectors.json encoding)
static std::string be_hex(const fp::fe& x) {
    std::byte b[32]; fp::fe_to_le_bytes(x, b);
    char h[65]; for (int i = 0; i < 32; ++i) std::snprintf(h + 2*i, 3, "%02x", (unsigned)(std::uint8_t)b[31 - i]);
    return h;
}
// the HISTORICAL claim_from_C (two multiplies per element) — the reference
static fp::fe claim_from_C_reference(const std::vector<fp::fe>& C, unsigned rows, unsigned cols,
                                     const fp::fe& gamma, const fp::fe& delta) {
    fp::fe acc = fp::fe_zero();
    fp::fe gp = fp::fe_one();
    for (unsigned i = 0; i < rows; ++i) {
        fp::fe dp = fp::fe_one();
        for (unsigned j = 0; j < cols; ++j) {
            acc = fp::fe_add(acc, fp::fe_mul(gp, fp::fe_mul(dp, C[i * cols + j])));
            dp = fp::fe_mul(dp, delta);
        }
        gp = fp::fe_mul(gp, gamma);
    }
    return acc;
}

int main() {
    std::printf("== step88: P23 verifier cost work, bit-identical (DEF-463/466) ==\n");
    const bool ni = digest::sha_ni_available();
    // DEF-477: the production dispatch uses the hardware transform only when it is
    // MEASURED faster (on some Intel Xeon hosts it is 30x slower than the portable
    // code). This test is about IDENTITY, so it forces the hardware path wherever the
    // CPU has it, whatever the measurement would choose.
    digest::g_sha_ni_force = true;
    std::printf("   sha-ni on this cpu: %s; measured faster than portable: %s (production uses %s)\n",
                ni ? "yes" : "no (hardware half skipped)", digest::sha256_hw_faster() ? "yes" : "no",
                (ni && digest::sha256_hw_faster()) ? "the hardware transform" : "the portable transform");

    // ---------- S1: hardware vs portable block transform ----------
    {
        struct { const char* in; const char* hex; } kat[] = {
            {"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
            {"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
            {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
             "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
        };
        for (auto& k : kat) {
            std::uint8_t o[32]; digest::sha256((const std::uint8_t*)k.in, std::strlen(k.in), o);
            char h[65]; for (int i = 0; i < 32; ++i) std::snprintf(h + 2*i, 3, "%02x", o[i]);
            CHECK(std::strcmp(h, k.hex) == 0, "FIPS 180-4 known answer");
        }
        if (ni) {
            std::mt19937_64 rng(20261231);
            for (std::size_t len : {0u,1u,3u,55u,56u,57u,63u,64u,65u,119u,127u,128u,129u,1000u,65536u,1u<<20}) {
                std::vector<std::uint8_t> d(len);
                for (auto& b : d) b = (std::uint8_t)rng();
                std::uint8_t o1[32], o2[32], o3[32];
                digest::g_sha_ni_enabled = true;  digest::sha256(d.data(), len, o1);
                digest::g_sha_ni_enabled = false; digest::sha256(d.data(), len, o2);
                digest::g_sha_ni_enabled = true;
                digest::Sha256 c; std::size_t off = 0, chunk = 1 + (len % 37);     // streamed in odd chunks
                while (off < len) { std::size_t t = std::min(chunk, len - off); c.update(d.data() + off, t); off += t; chunk = 1 + (chunk * 7 % 61); }
                c.finish(o3);
                CHECK(std::memcmp(o1, o2, 32) == 0, "hardware == portable on random input (every padding class)");
                CHECK(std::memcmp(o1, o3, 32) == 0, "streamed update == one-shot (the midstate-copy path commit_sha2 uses)");
            }
            digest::g_sha_ni_enabled = true;
        }
    }

    // ---------- S2: the golden sha2 commitment vector ----------
    pouw::g_challenge_law = "sha2";
    {
        std::vector<fp::fe> one{fp::fe_from_u64(1)};
        CHECK(be_hex(pouw::array_commit(one)) ==
              "10e7524a66053da8ca49d0bff090243654a0244997282f268d71e9a016cf42a6",
              "P20 golden vector: commit_sha2({1}) (receipts/golden_vectors.json)");
    }

    // ---------- S3: a large commitment is path-independent ----------
    {
        const unsigned n = 48;
        const auto A = mat(n, n, 7);
        pouw::g_challenge_law = "sha2";
        digest::g_sha_ni_enabled = false; const auto c_portable = pouw::array_commit(A);
        digest::g_sha_ni_enabled = true;  const auto c_hw = pouw::array_commit(A);
        CHECK(c_portable == c_hw, "array_commit over 2,304 elements: hardware == portable");
        // and the historical DIGEST schedule is unchanged: tag | le32(count) | bytes | le64(nonce)
        {
            std::vector<std::uint8_t> msg;
            const char TAG[] = "HSM_POUW_COMMIT_v2|";
            msg.insert(msg.end(), TAG, TAG + sizeof(TAG) - 1);
            const std::uint32_t cnt = (std::uint32_t)A.size();
            for (int k = 0; k < 4; ++k) msg.push_back((std::uint8_t)(cnt >> (8 * k)));
            for (const auto& e : A) { std::byte b[32]; fp::fe_to_le_bytes(e, b); msg.insert(msg.end(), (std::uint8_t*)b, (std::uint8_t*)b + 32); }
            fp::fe want{}; bool found = false;
            for (std::uint64_t nonce = 0; nonce < 64 && !found; ++nonce) {
                std::vector<std::uint8_t> m = msg;
                for (int k = 0; k < 8; ++k) m.push_back((std::uint8_t)(nonce >> (8 * k)));
                std::uint8_t dig[32]; digest::sha256(m.data(), m.size(), dig);
                std::byte bb[32]; for (int i = 0; i < 32; ++i) bb[i] = std::byte(dig[i]);
                const auto r = fp::fe_from_le_bytes(bb);
                if (r.ok) { want = r.value; found = true; }
            }
            CHECK(found && want == c_hw, "the commitment is the first nonce whose SHA-256(tag|le32(count)|bytes|le64(nonce)) is < p");
        }
    }

    // ---------- S4: claim_from_C equals the historical formula ----------
    {
        const fp::fe g = fp::fe_from_u64(7), d = fp::fe_from_u64(11);
        unsigned cases = 0;
        for (unsigned rows : {1u, 2u, 5u, 16u}) for (unsigned cols : {1u, 3u, 16u}) {
            const auto C = mat(rows, cols, 100 + rows * 31 + cols);
            CHECK(pouw::claim_from_C(C, rows, cols, g, d) == claim_from_C_reference(C, rows, cols, g, d),
                  "claim_from_C (row sums) == the historical double loop");
            ++cases;
        }
        // a full-width product (not small values): the honest C = A*B
        const unsigned n = 24;
        const auto A = mat(n, n, 3), B = mat(n, n, 4);
        std::vector<fp::fe> C((std::size_t)n * n);
        pouw::gemm(A.data(), B.data(), C.data(), n);
        CHECK(pouw::claim_from_C(C, n, n, g, d) == claim_from_C_reference(C, n, n, g, d),
              "claim_from_C on a full-width product");
        std::printf("   claim_from_C reference agreement: %u rectangular cases + 1 product\n", cases);
    }

    // ---------- S5: round trips under both laws ----------
    {
        const unsigned n = 16;
        const auto A = mat(n, n, 1), B = mat(n, n, 2);
        std::vector<fp::fe> C((std::size_t)n * n);
        pouw::gemm(A.data(), B.data(), C.data(), n);
        for (const char* law : {"sponge", "sha2"}) {
            pouw::g_challenge_law = law;
            const auto P = pouw::prove_gemm_v2(A, B, C, n, n, n);
            CHECK(pouw::verify_gemm_v2(P, A, B, C), "prove/verify round trip after the changes");
            auto C2 = C; C2[9] = fp::fe_add(C2[9], fp::fe_from_u64(1));
            CHECK(!pouw::verify_gemm_v2(P, A, B, C2), "a tampered output still fails (binding intact)");
        }
        pouw::g_challenge_law = "sponge";
    }

    digest::g_sha_ni_force = false;
    std::printf(fails ? "== step88: %d FAILURE(S) ==\n" : "== step88: PASS ==\n", fails);
    return fails ? 1 : 0;
}
