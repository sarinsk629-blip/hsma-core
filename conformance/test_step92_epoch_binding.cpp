// HSMA :: test_step92 - P26: the epoch proof's statement binding (DEF-484) and the
// genesis committee's honest scope (DEF-485).
//
// THE REVIEW'S FINDING (2027-01-02): "the epoch proof can be forged - the verifier
// never ties the proof to real ledger data; I rebuilt its logic and it accepted
// 400 of 400 fake proofs." TRUE as stated: the proof carried its own statement
// commitment and wrap_verify never compared it to anything the caller derived.
// Now the statement is an INPUT of the verifier (CA-R448): a proof over any other
// statement dies at stage 6 before any other check, and a verifier that expects a
// different statement refuses an honest proof too.
#include <hsma/whir.hpp>
#include <hsma/pcs.hpp>
#include <hsma/threshold/dkg_vss.hpp>
#include <hsma/threshold/dkg.hpp>
#include <cstdio>
#include <vector>
using namespace hsma;

static int fails = 0;
static void chk(bool ok, const char* w) { if (!ok) { std::printf("FAIL: %s\n", w); ++fails; } }

static std::vector<fp::fe> evals_of(unsigned seed, std::size_t n) {
    std::vector<fp::fe> v(n, fp::fe_zero());
    std::uint64_t st = seed;
    for (auto& x : v) { st ^= st << 13; st ^= st >> 7; st ^= st << 17; x = fp::fe_from_u64(st * 0x9E3779B97F4A7C15ULL); }
    return v;
}

int main() {
    std::printf("test_step92: the epoch proof's statement binding (DEF-484) + the genesis committee's scope (DEF-485)\n");
    const unsigned nv = 5;
    const std::size_t width = (std::size_t)1 << nv;
    const auto evals = evals_of(0xAFFE, width);          // the caller's ledger statement
    const fp::fe expected_C = pcs::commit(evals);        // what the verifier derives ITSELF

    // ---- S1: the honest proof verifies against its own statement ----
    const auto P = whir::wrap_open(evals);
    unsigned st = 99;
    chk(whir::wrap_verify(P, nv, expected_C, &st) && st == 0, "S1 honest pi_E verifies against the caller's statement");
    // the SAME proof against a different expected statement is refused (the
    // reviewer's forge, run the other way: the verifier's statement rules)
    st = 99;
    chk(!whir::wrap_verify(P, nv, pcs::commit(evals_of(0xBEEF, width)), &st) && st == 6,
        "S1 an honest proof over another statement is REFUSED (stage 6)");

    // ---- S2: THE REVIEW'S FORGERY - a proof over any other statement ----
    // wrap_open over a doctored ledger produced a self-consistent proof that the
    // old wrap_verify accepted (their model: 400 of 400). The statement check kills
    // it before any sumcheck work.
    {
        auto forged_evals = evals;
        for (std::size_t i = 0; i < forged_evals.size(); i += 7) forged_evals[i] = fp::fe_add(forged_evals[i], fp::fe_one());
        unsigned forged_accepted = 0;
        for (int t = 0; t < 400; ++t) {
            auto ev = evals_of((unsigned)(0x400 + t), width);
            ev[0] = fp::fe_add(ev[0], fp::fe_from_u64((std::uint64_t)t + 1));   // a different ledger per proof
            const auto F = whir::wrap_open(ev);
            st = 99;
            if (whir::wrap_verify(F, nv, expected_C, &st)) ++forged_accepted;
            else chk(st == 6, "S2 the forgery dies at the statement check");
        }
        chk(forged_accepted == 0, "S2 0 of 400 forged epoch proofs accepted (the review's model: 400 of 400)");
    }

    // ---- S3: the wire round-trip keeps the binding; the field tamper negatives die at their stages ----
    {
        const auto wire = whir::wire_encode(P);
        whir::Proof D{};
        st = 99;
        chk(whir::wire_decode(wire.data(), wire.size(), D) && whir::wrap_verify(D, nv, expected_C, &st) && st == 0,
            "S3 the wire round-trip verifies against the same statement");
        auto Q = D; Q.C = fp::fe_add(Q.C, fp::fe_one());
        st = 99;
        chk(!whir::wrap_verify(Q, nv, expected_C, &st) && st == 6, "S3 a transported statement change dies at stage 6");
        auto T = D; T.ood[0] = fp::fe_add(T.ood[0], fp::fe_one());
        st = 99;
        chk(!whir::wrap_verify(T, nv, expected_C, &st) && st == 3, "S3 an ood tamper still dies at stage 3");
        auto U = D; U.T1.d = 2;
        st = 99;
        chk(!whir::wrap_verify(U, nv, expected_C, &st) && st == 1, "S3 a degree tamper still dies at stage 1");
    }

    // ---- S4 (DEF-485): the genesis committee is DETERMINISTIC from the beacon ----
    // Two independent deals of the same epoch derive the same polynomial, the same
    // member keys and the same envelope secret f(0). That is WHY the genesis mempool
    // is public (anyone can run the same lines) - pinned here so no document can
    // quietly claim otherwise, and so a future private deal has a test to differ from.
    {
        threshold::vss::Transcript A{}, B{};
        chk(threshold::vss::deal(A, 0, 5, 3) && threshold::vss::deal(B, 0, 5, 3), "S4 two independent deals");
        auto y_eq = [](const threshold::g2::G2Pt& P_, const threshold::g2::G2Pt& Q_) {
            std::uint64_t xa[6], ya[6], xb[6], yb[6], tail_a[6], tail_b[6];
            if (!threshold::g2::to_affine(P_, xa, ya, tail_a, tail_b) ||
                !threshold::g2::to_affine(Q_, xb, yb, tail_a, tail_b)) return false;
            for (int k = 0; k < 6; ++k) if (xa[k] != xb[k] || ya[k] != yb[k]) return false;
            return true;
        };
        bool same = (A.f.c[0] == B.f.c[0]) && (A.f.c[1] == B.f.c[1]);
        for (std::uint64_t j = 1; j <= 5 && same; ++j) same = y_eq(A.Y[j], B.Y[j]);
        chk(same, "S4 the epoch-0 keys are identical on both nodes (public by construction, DEF-485)");
        const auto s = threshold::dkg::share_for(A.f, 3);
        chk(s == threshold::dkg::share_for(B.f, 3), "S4 a member's share is computable by anyone (the honest scope)");
    }

    std::printf("test_step92: %s (%d failures)\n", fails ? "FAIL" : "ALL PASS", fails);
    return fails ? 1 : 0;
}
