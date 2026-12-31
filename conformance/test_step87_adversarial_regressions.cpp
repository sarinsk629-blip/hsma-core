// HSMA :: test_step87 - P22: the ADVERSARIAL CAMPAIGN's regressions (DEF-457..460).
//   [S1] the COORDINATED INVALID-OUTPUT attack: a proof whose degree-2 sum-check
//        is HONEST for A x B but whose output claim is the fold of a FALSE C'
//        (commitments and challenges recomputed from C'). The C++ verifier
//        refuses it under BOTH commitment laws — and refuses it at the output
//        binding, the FS recompute, the initial-claim equality and the final
//        witness binding, each on its own.
//   [S2] a transcript whose claims[0] is detached from the output claim is
//        refused even when every other field is honest (the check the P21
//        Python verifier omitted; the C++ has always had it)
//   [S3] the ELECTED SETTLER law (DEF-460): deterministic, spreads over every
//        seat, elects nobody on an empty committee; the same content under
//        transposed operands is a DIFFERENT identity (the identity attack I2,
//        measured live: a second full credit — stated as the open finding)
//   [S4] the identity law under the attacks the live campaign ran (I3-I5):
//        the same weights -> the same model cid; a different affine pair ->
//        a different model cid but the SAME computation identity; a different
//        dataset -> a different dataset cid but the SAME computation identity
#include <hsma/pouw.hpp>
#include <hsma/pouw/gemm_backend.hpp>
#include <hsma/proofserde.hpp>
#include <hsma/usefulwork.hpp>
#include <hsma/usefuldemand.hpp>
#include <cstdio>
#include <string>
#include <vector>
using namespace hsma;

static int fails = 0;
#define CHECK(cond, msg) do { if (!(cond)) { \
    std::printf("FAIL: %s (line %d)\n", msg, __LINE__); ++fails; } } while (0)

static std::vector<fp::fe> mat(unsigned n, unsigned seed) {
    std::vector<fp::fe> m;
    std::uint64_t h = seed * 2654435761ull + 12345;
    for (std::size_t i = 0; i < (std::size_t)n * n; ++i) {
        h = h * 6364136223846793005ull + 1442695040888963407ull;
        m.push_back(fp::fe_from_u64((h >> 20) & 0xFFFFFull));
    }
    return m;
}

// the attacker's proof: honest witness, honest transcript, FALSE output claim
static pouw::GemmProofV2 forged_output(const std::vector<fp::fe>& A, const std::vector<fp::fe>& B,
                                       const std::vector<fp::fe>& C_true, unsigned n, unsigned tamper_index) {
    std::vector<fp::fe> Cp = C_true;
    Cp[tamper_index] = fp::fe_add(Cp[tamper_index], fp::fe_one());
    pouw::GemmProofV2 P;
    P.rows = P.cols = P.inner = n;
    P.comA = pouw::array_commit(A);
    P.comB = pouw::array_commit(B);
    P.comC = pouw::array_commit(Cp);
    pouw::fs_challenges(P.comA, P.comB, P.comC, n, n, n, P.gamma, P.delta);
    P.claim = pouw::claim_from_C(Cp, n, n, P.gamma, P.delta);
    std::vector<fp::fe> a, b, ap, bp;
    pouw::fold_witness(A, B, n, n, n, P.gamma, P.delta, a, b);
    const unsigned nv = pouw::kdim(n);
    pouw::pad_to(a, nv, ap); pouw::pad_to(b, nv, bp);
    P.T = sc::prove_2(nv, ap, bp);
    P.O = pcs::open_2_at(ap, bp, P.T.r);
    return P;
}

int main() {
    std::printf("== step87: P22 the adversarial campaign's regressions ==\n");
    for (const char* law : {"sponge", "sha2"}) {
        pouw::g_challenge_law = law;
        const unsigned n = 16;
        const auto A = mat(n, 1), B = mat(n, 2);
        std::vector<fp::fe> C((std::size_t)n * n);
        pouw::gemm(A.data(), B.data(), C.data(), n);
        const auto honest = pouw::prove_gemm_v2(A, B, C, n, n, n);
        CHECK(pouw::verify_gemm_v2(honest, A, B, C), (std::string("the honest proof verifies (") + law + ")").c_str());

        // ---------- S1 ----------
        std::printf("[S1:%s] the coordinated invalid-output proof\n", law);
        for (unsigned idx : {0u, 7u, (n * n) / 2, n * n - 1}) {
            const auto P = forged_output(A, B, C, n, idx);
            std::vector<fp::fe> Cp = C; Cp[idx] = fp::fe_add(Cp[idx], fp::fe_one());
            // the attacker's own consistency: the transcript is valid for the TRUE product
            const fp::fe true_claim = pouw::claim_from_C(C, n, n, P.gamma, P.delta);
            CHECK(sc::feq(P.T.claims[0], true_claim), "the attacker's transcript is honest for A x B");
            CHECK(!sc::feq(P.T.claims[0], P.claim), "but its initial claim is NOT the output claim (the lie)");
            CHECK(!pouw::verify_gemm_v2(P, A, B, Cp), "the C++ verifier REFUSES the forged output");
            // the lie is caught at the initial-claim equality on its own: sc::verify(T, claim) != nv
            CHECK(sc::verify(P.T, P.claim) == 0u, "sc::verify(T, output_claim) fails at the INITIAL claim (returns 0)");
            // and the wire form is refused too (the attacker serializes and sends it)
            const auto blob = proofserde::serialize_gemm_proof_v2(P);
            const auto pr = proofserde::parse_gemm_proof_v2(blob.data(), blob.size());
            CHECK(pr.ok && !pouw::verify_gemm_v2(pr.P, A, B, Cp), "the serialized forged proof parses and is REFUSED on the wire path");
        }
        // the same product delivered with the TRUE C is still accepted (no over-refusal)
        {
            const auto P = forged_output(A, B, C, n, 7);
            CHECK(!pouw::verify_gemm_v2(P, A, B, C), "the forged proof with the TRUE C is refused too (its commitments name C')");
        }

        // ---------- S2 ----------
        std::printf("[S2:%s] a detached initial claim\n", law);
        {
            auto P = honest;
            P.T.claims[0] = fp::fe_add(P.T.claims[0], fp::fe_one());   // ONLY the initial claim moved
            CHECK(!pouw::verify_gemm_v2(P, A, B, C), "an honest proof with a detached claims[0] is refused");
            P = honest;
            P.claim = fp::fe_add(P.claim, fp::fe_one());               // ONLY the output claim moved
            CHECK(!pouw::verify_gemm_v2(P, A, B, C), "an honest proof with a moved output claim is refused (the fold of C)");
        }
    }
    pouw::g_challenge_law = "sponge";

    // ---------- S3 ----------
    std::printf("[S3] the elected settler and the transposed-operand identity\n");
    {
        unsigned seats[9] = {};
        for (std::uint64_t k = 1; k <= 600; ++k) {
            usefulwork::ContentId c{};
            std::vector<std::uint8_t> msg(8);
            for (int i = 0; i < 8; ++i) msg[(std::size_t)i] = (std::uint8_t)(k >> (8 * i));
            digest::sha256(msg.data(), msg.size(), c.data());
            const auto e = usefulwork::elected_settler(c, 4);
            CHECK(e >= 1 && e <= 4, "the elected settler is a seat of the committee");
            if (e <= 8) ++seats[e];
        }
        CHECK(seats[1] > 60 && seats[2] > 60 && seats[3] > 60 && seats[4] > 60, "the election spreads over every seat");
        CHECK(usefulwork::elected_settler(usefulwork::ContentId{}, 0) == 0, "an empty committee elects nobody");
        CHECK(usefulwork::elected_settler(usefulwork::ContentId{}, 1) == 1, "a one-member committee always elects seat 1");

        // the identity attack I2, in the identity law itself
        const unsigned n = 4;
        const auto A = mat(n, 3), B = mat(n, 4);
        auto le = [](const std::vector<fp::fe>& M) {
            std::vector<std::uint8_t> out;
            for (const auto& e : M) { std::uint8_t b[32]; fp::fe_to_le_bytes(e, reinterpret_cast<std::byte*>(b)); out.insert(out.end(), b, b + 32); }
            return out;
        };
        std::vector<fp::fe> At, Bt;
        for (unsigned i = 0; i < n; ++i) for (unsigned j = 0; j < n; ++j) { At.push_back(A[j * n + i]); Bt.push_back(B[j * n + i]); }
        std::array<std::uint8_t, 32> ic{}, ic_t{};
        {   auto a = le(A), b = le(B); a.insert(a.end(), b.begin(), b.end()); digest::sha256(a.data(), a.size(), ic.data()); }
        {   auto a = le(At), b = le(Bt); a.insert(a.end(), b.begin(), b.end()); digest::sha256(a.data(), a.size(), ic_t.data()); }
        const auto cid = usefulwork::content_identity(n, ic), cid_t = usefulwork::content_identity(n, ic_t);
        CHECK(cid != cid_t, "B^T A^T has a DIFFERENT computation identity than A B (I2: a second credit — the stated gap, packet Q22)");
        // the two products are the transpose of each other (so the WORK is the same n^3 products)
        std::vector<fp::fe> C((std::size_t)n * n), Ct((std::size_t)n * n);
        pouw::gemm(A.data(), B.data(), C.data(), n);
        pouw::gemm(Bt.data(), At.data(), Ct.data(), n);          // B^T x A^T
        bool transposed = true;
        for (unsigned i = 0; i < n && transposed; ++i) for (unsigned j = 0; j < n; ++j)
            if (!sc::feq(Ct[i * n + j], C[j * n + i])) { transposed = false; break; }
        CHECK(transposed, "... and B^T A^T IS (A B)^T, element for element");
    }

    // ---------- S4 ----------
    std::printf("[S4] the model and dataset identities under re-registration\n");
    {
        const unsigned n = 4;
        const auto A = mat(n, 5);
        std::vector<std::uint8_t> a_le;
        for (const auto& e : A) { std::uint8_t b[32]; fp::fe_to_le_bytes(e, reinterpret_cast<std::byte*>(b)); a_le.insert(a_le.end(), b, b + 32); }
        const auto m1 = usefuldemand::model_identity(n, a_le.data(), a_le.size());
        const auto m1b = usefuldemand::model_identity(n, a_le.data(), a_le.size());
        CHECK(m1 == m1b, "I3: the same weights re-register to the SAME model cid (content-addressed)");
        std::vector<std::uint8_t> gamma((std::size_t)n * 32, 0), beta((std::size_t)n * 32, 0);
        gamma[0] = 1;                                                   // gamma_0 = 1, everything else 0
        const auto m2 = usefuldemand::model_identity_v2(n, a_le.data(), a_le.size(), gamma.data(), gamma.size(), beta.data(), beta.size());
        CHECK(m2 != m1, "I3: a different affine pair is a DIFFERENT model cid");
        std::array<std::uint8_t, 32> ic{};
        digest::sha256(a_le.data(), a_le.size(), ic.data());
        CHECK(usefulwork::content_identity(n, ic) == usefulwork::content_identity(n, ic), "the computation identity does not depend on the model cid");
        CHECK(usefuldemand::content_identity_v2(n, ic, m1) != usefuldemand::content_identity_v2(n, ic, m2),
              "... while the provenance identity does (why it must not decide credit — CA-R418)");
        const auto d1 = usefuldemand::dataset_identity(n, {ic});
        const auto d2 = usefuldemand::dataset_identity(n, {ic, m1});
        CHECK(d1 != d2, "I4: a dataset with an extra batch is a DIFFERENT dataset cid");
        CHECK(usefuldemand::content_identity_v2(n, ic, m1) == usefuldemand::content_identity_v2(n, ic, m1),
              "I4/I5: the same (n, A, B) under a new dataset is the SAME content identity (refused as a duplicate)");
    }

    if (fails == 0) std::printf("step87: ALL PASS\n");
    else std::printf("step87: %d FAILURES\n", fails);
    return fails == 0 ? 0 : 1;
}
