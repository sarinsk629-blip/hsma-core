// HSMA :: poseidon_vectors.cpp - P21 (DEF-448): golden vectors for the
// INDEPENDENT reference verifier. The Python verifier must agree with the C++
// field, Poseidon-3 permutation, domain IVs, sponge commitment and the
// GEMM-sumcheck transcript. This tool dumps every constant and a set of
// known-answer vectors as JSON so the Python side can be checked WITHOUT
// sharing any code with the C++ implementation (the point of DEF-448).
//
// usage: poseidon_vectors <out.json>
#include <hsma/pouw.hpp>
#include <hsma/pouw/gemm_backend.hpp>
#include <hsma/pcs.hpp>
#include <hsma/proofserde.hpp>
#include <hsma/usefulwork.hpp>
#include <hsma/usefuldemand.hpp>
#include <hsma/poseidon.hpp>
#include <pallas_params_gen.hpp>
#include <poseidon_params_gen.hpp>
#include <domain_registry_gen.hpp>
#include <cstdio>
#include <string>
#include <vector>
using namespace hsma;

static void hex32(const fp::fe& x, char* out) {
    std::uint8_t b[32];
    fp::fe_to_le_bytes(x, reinterpret_cast<std::byte*>(b));
    for (int i = 31; i >= 0; --i) std::sprintf(out + (31 - i) * 2, "%02x", b[i]);
    out[64] = 0;
}
static void hex_limbs(const std::array<std::uint64_t,4>& l, char* out) {
    // canonical integer, big-endian hex (limb 3 is most significant)
    std::uint8_t b[32];
    for (int i = 0; i < 4; ++i) for (int k = 0; k < 8; ++k) b[i*8+k] = (std::uint8_t)(l[i] >> (8*k));
    for (int i = 31; i >= 0; --i) std::sprintf(out + (31 - i) * 2, "%02x", b[i]);
    out[64] = 0;
}

static std::vector<fp::fe> mat(unsigned n, unsigned seed) {
    std::vector<fp::fe> m;
    std::uint64_t h = seed * 2654435761ull + 12345;
    for (std::size_t i = 0; i < (std::size_t)n * n; ++i) {
        h = h * 6364136223846793005ull + 1442695040888963407ull;
        m.push_back(fp::fe_from_u64((h >> 20) & 0xFFFFFull));
    }
    return m;
}

int main(int argc, char** argv) {
    if (argc < 2) { std::fprintf(stderr, "usage: poseidon_vectors <out.json>\n"); return 2; }
    FILE* f = std::fopen(argv[1], "w");
    if (!f) { std::perror("open"); return 2; }
    char h[65];
    std::fprintf(f, "{\n");
    // ---- the field ----
    hex_limbs(pallas_gen::MOD, h);
    std::fprintf(f, "  \"p\": \"%s\",\n", h);
    // ---- Poseidon-3 parameters ----
    std::fprintf(f, "  \"poseidon\": {\"t\": %u, \"rf\": %u, \"rp\": %u, \"rc_count\": %u,\n",
                 p3_gen::T, p3_gen::RF, p3_gen::RP, p3_gen::RC_COUNT);
    std::fprintf(f, "    \"rc\": [");
    for (unsigned k = 0; k < p3_gen::RC_COUNT; ++k) {
        hex_limbs(p3_gen::RC_CANON[k], h);
        std::fprintf(f, "%s\n      \"%s\"", k ? "," : "", h);
    }
    std::fprintf(f, "\n    ],\n    \"mds\": [\n");
    for (int i = 0; i < 3; ++i) {
        std::fprintf(f, "      [");
        for (int j = 0; j < 3; ++j) {
            hex_limbs(p3_gen::MDS_CANON[i][j], h);
            std::fprintf(f, "%s\"%s\"", j ? ", " : "", h);
        }
        std::fprintf(f, "]%s\n", i < 2 ? "," : "");
    }
    std::fprintf(f, "    ]},\n");
    // ---- domain IVs ----
    std::fprintf(f, "  \"iv\": {\n");
    bool first = true;
    for (std::size_t d = 0; d < static_cast<std::size_t>(dom::Dom::COUNT); ++d) {
        // the IV table only holds the domains the registry names; mirror the enum order
        hex32(fp::iv_of(static_cast<dom::Dom>(d)), h);
        std::fprintf(f, "%s    \"%s\": \"%s\"", first ? "" : ",\n", std::string(dom::TAG_NAMES[d]).c_str(), h);
        first = false;
    }
    std::fprintf(f, "\n  },\n");
    // ---- known-answer vectors ----
    std::fprintf(f, "  \"poseidon3\": [\n");
    {
        struct V { unsigned d; std::uint64_t l, r; };
        const V vs[] = {{34u, 1, 2}, {34u, 0, 0}, {34u, 7, 0xffffffffffffffffull},
                        {35u, 1, 2}, {35u, 12345, 67890}, {33u, 5, 6}};
        for (const auto& v : vs) {
            const auto o = fp::poseidon3(static_cast<dom::Dom>(v.d), fp::fe_from_u64(v.l), fp::fe_from_u64(v.r));
            hex32(o, h);
            std::fprintf(f, "    {\"dom\": %u, \"l\": %llu, \"r\": %llu, \"out\": \"%s\"}%s\n",
                         v.d, (unsigned long long)v.l, (unsigned long long)v.r, h,
                         &v == vs + 5 ? "" : ",");
        }
    }
    std::fprintf(f, "  ],\n");
    std::fprintf(f, "  \"sponge_commit\": [\n");
    {
        std::vector<std::vector<std::uint64_t>> sets = {{}, {1}, {1, 2}, {1, 2, 3}, {5, 0, 9, 4, 4, 4}};
        unsigned idx = 0;
        for (const auto& s : sets) {
            std::vector<fp::fe> ev;
            for (std::uint64_t x : s) ev.push_back(fp::fe_from_u64(x));
            hex32(pcs::commit(ev), h);
            std::fprintf(f, "    {\"evals\": [");
            for (std::size_t i = 0; i < s.size(); ++i) std::fprintf(f, "%s%llu", i ? ", " : "", (unsigned long long)s[i]);
            std::fprintf(f, "], \"commit\": \"%s\"}%s\n", h, ++idx == sets.size() ? "" : ",");
        }
    }
    std::fprintf(f, "  ],\n");
    std::fprintf(f, "  \"sha2_commit\": [\n");
    {
        pouw::g_challenge_law = "sha2";
        std::vector<std::vector<std::uint64_t>> sets = {{}, {1}, {1, 2}, {1, 2, 3}};
        unsigned idx = 0;
        for (const auto& s : sets) {
            std::vector<fp::fe> ev;
            for (std::uint64_t x : s) ev.push_back(fp::fe_from_u64(x));
            hex32(pouw::commit_sha2(ev), h);
            std::fprintf(f, "    {\"evals\": [");
            for (std::size_t i = 0; i < s.size(); ++i) std::fprintf(f, "%s%llu", i ? ", " : "", (unsigned long long)s[i]);
            std::fprintf(f, "], \"commit\": \"%s\"}%s\n", h, ++idx == sets.size() ? "" : ",");
        }
        pouw::g_challenge_law = "sponge";
    }
    std::fprintf(f, "  ],\n");
    // ---- GEMM proof vectors: a full proof blob (hex) + its inputs, for n = 8 ----
    std::fprintf(f, "  \"gemm\": [\n");
    {
        for (unsigned n : {8u, 16u}) {
            const auto A = mat(n, 1), B = mat(n, 2);
            std::vector<fp::fe> C((std::size_t)n * n);
            pouw::gemm(A.data(), B.data(), C.data(), n);
            const auto P = pouw::prove_gemm_v2(A, B, C, n, n, n);
            const bool ok = pouw::verify_gemm_v2(P, A, B, C);
            const auto blob = proofserde::serialize_gemm_proof_v2(P);
            std::string bh;
            for (std::uint8_t b : blob) { char t[3]; std::snprintf(t, 3, "%02x", b); bh += t; }
            std::fprintf(f, "    {\"n\": %u, \"verify\": %s, \"blob_hex\": \"%s\", \"a_hex\": \"", n, ok ? "true" : "false", bh.c_str());
            for (const auto& e : A) { hex32(e, h); std::fprintf(f, "%s", h); }
            std::fprintf(f, "\", \"b_hex\": \"");
            for (const auto& e : B) { hex32(e, h); std::fprintf(f, "%s", h); }
            std::fprintf(f, "\", \"c_hex\": \"");
            for (const auto& e : C) { hex32(e, h); std::fprintf(f, "%s", h); }
            std::fprintf(f, "\"}%s\n", n == 8 ? "," : "");
        }
    }
    std::fprintf(f, "  ],\n");
    // ---- hash-to-field decree map vector ----
    std::fprintf(f, "  \"decree_map\": [\n");
    {
        for (std::uint64_t seed : {1ull, 2ull, 3ull, 0xdeadbeefull}) {
            std::uint8_t d[32];
            for (int i = 0; i < 32; ++i) d[i] = (std::uint8_t)(seed * 131ull + i);
            const auto fev = usefulwork::decree_digest_to_field(d);
            hex32(fev, h);
            std::fprintf(f, "    {\"digest_hex\": \"");
            for (int i = 0; i < 32; ++i) std::fprintf(f, "%02x", d[i]);
            std::fprintf(f, "\", \"fe\": \"%s\"}%s\n", h, seed == 0xdeadbeefull ? "" : ",");
        }
    }
    std::fprintf(f, "  ],\n");
    std::fprintf(f, "  \"fs\": [\n");
    {
        // fs_challenges vectors for a few (comA, comB, comC, rows, cols, inner)
        struct V { std::uint64_t a, b, c; unsigned r, cc, i; };
        const V vs[] = {{1, 2, 3, 4, 4, 4}, {7, 11, 13, 65, 65, 65}, {1, 1, 1, 8, 8, 8}};
        for (const auto& v : vs) {
            fp::fe g, dl;
            pouw::fs_challenges(fp::fe_from_u64(v.a), fp::fe_from_u64(v.b), fp::fe_from_u64(v.c), v.r, v.cc, v.i, g, dl);
            hex32(g, h); std::string gs = h;
            hex32(dl, h);
            std::fprintf(f, "    {\"comA\": %llu, \"comB\": %llu, \"comC\": %llu, \"rows\": %u, \"cols\": %u, \"inner\": %u, \"gamma\": \"%s\", \"delta\": \"%s\"}%s\n",
                         (unsigned long long)v.a, (unsigned long long)v.b, (unsigned long long)v.c, v.r, v.cc, v.i, gs.c_str(), h,
                         &v == vs + 2 ? "" : ",");
        }
    }
    std::fprintf(f, "  ],\n");
    // ---- P21 (DEF-449): a sha2-law proof at n = 8 (for the sha2 mutation campaign) ----
    std::fprintf(f, "  \"gemm_sha2\": [\n");
    {
        pouw::g_challenge_law = "sha2";
        const unsigned n = 8;
        const auto A = mat(n, 1), B = mat(n, 2);
        std::vector<fp::fe> C((std::size_t)n * n);
        pouw::gemm(A.data(), B.data(), C.data(), n);
        const auto P = pouw::prove_gemm_v2(A, B, C, n, n, n);
        const bool ok = pouw::verify_gemm_v2(P, A, B, C);
        const auto blob = proofserde::serialize_gemm_proof_v2(P);
        std::string bh;
        for (std::uint8_t b : blob) { char t[3]; std::snprintf(t, 3, "%02x", b); bh += t; }
        std::fprintf(f, "    {\"n\": %u, \"verify\": %s, \"blob_hex\": \"%s\", \"a_hex\": \"", n, ok ? "true" : "false", bh.c_str());
        for (const auto& e : A) { hex32(e, h); std::fprintf(f, "%s", h); }
        std::fprintf(f, "\", \"b_hex\": \"");
        for (const auto& e : B) { hex32(e, h); std::fprintf(f, "%s", h); }
        std::fprintf(f, "\", \"c_hex\": \"");
        for (const auto& e : C) { hex32(e, h); std::fprintf(f, "%s", h); }
        std::fprintf(f, "\"}\n  ],\n");
        pouw::g_challenge_law = "sponge";
    }
    // ---- P21 (DEF-449): the content identity vectors ----
    std::fprintf(f, "  \"identity\": {\n");
    {
        // a small (n, ic) pair with known cid / claim_id; ic itself from a tiny A||B
        const unsigned n = 4;
        const auto A = mat(n, 11), B = mat(n, 12);
        std::vector<fp::fe> C((std::size_t)n * n);
        pouw::gemm(A.data(), B.data(), C.data(), n);
        std::vector<std::uint8_t> cat;
        for (const auto* M : {&A, &B}) for (const auto& e : *M) { std::uint8_t ob[32]; fp::fe_to_le_bytes(e, reinterpret_cast<std::byte*>(ob)); cat.insert(cat.end(), ob, ob + 32); }
        std::array<std::uint8_t, 32> ic{};
        digest::sha256(cat.data(), cat.size(), ic.data());
        const auto cid = usefulwork::content_identity(n, ic);
        std::uint8_t r32[32]; fp::fe_to_le_bytes(C[0], reinterpret_cast<std::byte*>(r32));
        std::vector<std::uint8_t> mat80;
        for (int k = 0; k < 8; ++k) mat80.push_back((std::uint8_t)((std::uint64_t)77 >> (8 * k)));
        for (int k = 0; k < 8; ++k) mat80.push_back((std::uint8_t)((std::uint64_t)n >> (8 * k)));
        mat80.insert(mat80.end(), ic.begin(), ic.end());
        mat80.insert(mat80.end(), r32, r32 + 32);
        std::array<std::uint8_t, 32> claim_id{};
        digest::sha256(mat80.data(), mat80.size(), claim_id.data());
        std::fprintf(f, "    \"n\": %u, \"work_id\": 77, \"ic_hex\": \"", n);
        for (std::uint8_t b : ic) std::fprintf(f, "%02x", b);
        std::fprintf(f, "\", \"cid_hex\": \"");
        for (std::uint8_t b : cid) std::fprintf(f, "%02x", b);
        std::fprintf(f, "\", \"result32_hex\": \"");
        for (int i = 0; i < 32; ++i) std::fprintf(f, "%02x", r32[i]);
        std::fprintf(f, "\", \"claim_id_hex\": \"");
        for (std::uint8_t b : claim_id) std::fprintf(f, "%02x", b);
        // model cids (v1: tag||le32(n)||a_raw ; v2 adds gamma,beta)
        const std::array<std::uint8_t, 32> zero{};
        const auto mc1 = usefuldemand::model_identity(n, cat.data(), (std::size_t)n * n * 32);   // a_raw = le(A), the first n^2*32 bytes of cat
        const std::vector<std::uint8_t> gb((std::size_t)n * 32 * 2, 0x01);
        const auto mc2 = usefuldemand::model_identity_v2(n, cat.data(), (std::size_t)n * n * 32,
                                                         gb.data(), (std::size_t)n * 32, gb.data() + (std::size_t)n * 32, (std::size_t)n * 32);
        std::fprintf(f, "\", \"model_cid_v1_hex\": \"");
        for (std::uint8_t b : mc1) std::fprintf(f, "%02x", b);
        std::fprintf(f, "\", \"model_cid_v2_hex\": \"");
        for (std::uint8_t b : mc2) std::fprintf(f, "%02x", b);
        const auto cid2 = usefuldemand::content_identity_v2(n, ic, mc1);
        std::fprintf(f, "\", \"cid_v2_hex\": \"");
        for (std::uint8_t b : cid2) std::fprintf(f, "%02x", b);
        std::fprintf(f, "\", \"a_hex\": \"");
        for (const auto& e : A) { hex32(e, h); std::fprintf(f, "%s", h); }
        std::fprintf(f, "\", \"b_hex\": \"");
        for (const auto& e : B) { hex32(e, h); std::fprintf(f, "%s", h); }
        std::fprintf(f, "\"\n  }\n");
    }
    std::fprintf(f, "}\n");
    std::fclose(f);
    std::printf("poseidon_vectors: wrote %s\n", argv[1]);
    return 0;
}
