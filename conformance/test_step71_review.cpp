// HSMA :: test_step71 - P7: the EXTERNAL-REVIEW hardening conformance.
// Every finding of the November 2026 independent review, killed at the law
// level and pinned here so it can never sleep again:
//   [R1] zero-dims: the rows=0/cols=0 zero-work transcript class -> REJECT
//   [R2] work-inflation label (1,1,512 over 64-elem arrays) -> REJECT, pays 0
//   [R3] truncated arrays -> REJECT (shape gate, before any crypto)
//   [R4] honest square path: ACCEPT + mac_count(N,N,N) == N^3 (reward-neutral)
//   [R5] the dims are FS-BOUND: a relabel changes the challenges
//   [R6] overflow-scale dims: u64-safe products, no wrap-into-accept
//   [R7] v3 OUTPUT registration: v2-only accepts an attacker-chosen output
//        (the hole), v3+regC REJECTS it
//   [R8] v3 honest external flow (verifier never multiplies): ACCEPT
//   [R9] mempool execute_batch ATOMICITY (DEF-412): a recipient fault leaves
//        the root unmoved and the debit unapplied (first regression for the
//        same-index/different-key collision fault)
//   [R10] fold f_exec ATOMICITY (DEF-413): same law, first f_exec coverage
//   [R11] weight_checked zero classes: zero dims pay zero, honest shape pays
//         the exact MAC count
#include <hsma/params.hpp>
#include <hsma/vault.hpp>
#include <hsma/update.hpp>
#include <hsma/tx.hpp>
#include <hsma/mempool.hpp>
#include <hsma/fold.hpp>
#include <hsma/pouw.hpp>
#include "pedersen_golden.hpp"
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <vector>

using namespace hsma;

static int failures = 0;
#define CHECK(cond, msg) do { if (!(cond)) { \
    std::printf("FAIL: %s (line %d)\n", msg, __LINE__); ++failures; } } while (0)

static fp::fe keyed(std::uint8_t b) {
    std::byte buf[32]{};
    buf[0] = std::byte{b};
    return fp::fe_from_le_bytes(buf).value;
}

// [R9/R10 fixture] an index twin: SAME index_of (canonical l[0]) as k, but a
// DIFFERENT key. index_of reads only l[0]; we flip a bit in the high canonical
// limbs (l[3], LE bytes 24..31) until fe_from_le_bytes accepts the result.
static fp::fe index_twin(const fp::fe& k) {
    const auto c = fp::fe_to_canonical(k);
    std::byte buf[32];
    for (int i = 0; i < 4; ++i)
        for (int j = 0; j < 8; ++j)
            buf[i*8 + j] = std::byte(static_cast<std::uint8_t>((c.l[i] >> (8*j)) & 0xFF));
    for (int byte = 24; byte < 32; ++byte)
        for (int bit = 0; bit < 8; ++bit) {
            std::byte b2[32];
            for (int i = 0; i < 32; ++i) b2[i] = buf[i];
            b2[byte] = std::byte(static_cast<std::uint8_t>(
                std::to_integer<int>(b2[byte]) ^ (1 << bit)));
            const auto d = fp::fe_from_le_bytes(b2);
            if (!d.ok) continue;
            const auto c2 = fp::fe_to_canonical(d.value);
            if (c.l[0] == c2.l[0] && !(c.l == c2.l)) return d.value;
        }
    return k;   // unreachable over any sane field
}

static void fill(std::vector<fp::fe>& v, std::uint64_t seed) {
    std::uint64_t st = seed * 0x9E3779B97F4A7C15ull + 1;
    for (auto& x : v) { st ^= st<<13; st ^= st>>7; st ^= st<<17; x = fp::fe_from_u64(st); }
}

int main() {
    // ══ [R4] the honest square path first - the control everything fights ══
    constexpr unsigned n = 8;
    std::vector<fp::fe> A(n*n), B(n*n), C(n*n);
    fill(A, 41); fill(B, 43);
    for (unsigned i = 0; i < n; ++i)
        for (unsigned j = 0; j < n; ++j) {
            fp::fe acc = fp::fe_zero();
            for (unsigned k = 0; k < n; ++k)
                acc = fp::fe_add(acc, fp::fe_mul(A[i*n+k], B[k*n+j]));
            C[i*n+j] = acc;
        }
    const pouw::GemmProofV2 Ph = pouw::prove_gemm_v2(A, B, C, n, n, n);
    const bool ok_h = pouw::verify_gemm_v2(Ph, A, B, C);
    std::printf("[R4] honest square n=8: verify %s | mac_count == n^3: %s\n",
                ok_h ? "ACCEPT" : "REJECT!!",
                pouw::mac_count(n, n, n) == (std::uint64_t)n*n*n ? "YES" : "NO");
    CHECK(ok_h, "R4 honest square proof verifies");
    CHECK(pouw::mac_count(n, n, n) == (std::uint64_t)n*n*n,
          "R4 reward law matches the old square law exactly");
    CHECK(Ph.rows == n && Ph.cols == n && Ph.inner == n, "R4 shape recorded");

    // ══ [R1] THE zero-work transcript class (the review's headline exploit) ══
    {   // the old law PROVED this shape: rows=0/cols=0 folds to the zero
        // witness and passed all six checks. The prover now refuses outright.
        const pouw::GemmProofV2 Pz = pouw::prove_gemm_v2(A, B, C, 0, 0, n);
        const bool refused = (Pz.rows == 0 && Pz.cols == 0 && Pz.inner == 0);
        const bool rej_zero = !pouw::verify_gemm_v2(Pz, A, B, C);
        // and a RELABELED honest proof (the wire-forgery form of the same
        // exploit) dies at the shape gate before any crypto:
        pouw::GemmProofV2 Pr = Ph; Pr.rows = 0; Pr.cols = 0; Pr.inner = 64;
        const bool rej_relabel = !pouw::verify_gemm_v2(Pr, A, B, C);
        std::printf("[R1] zero-dims: prover refused %s | zero proof rejected %s | "
                    "relabel(0,0,64) rejected %s\n",
                    refused ? "YES" : "NO", rej_zero ? "YES" : "NO",
                    rej_relabel ? "YES" : "NO");
        CHECK(refused, "R1 prover refuses the zero shape");
        CHECK(rej_zero, "R1 the refused (zeroed) proof cannot verify");
        CHECK(rej_relabel, "R1 the (0,0,64) relabel is dead at the gate");
    }

    // ══ [R2] the work-inflation label: pay 512^3 for 512 MACs - dead ══
    {   pouw::GemmProofV2 Pi = Ph; Pi.rows = 1; Pi.cols = 1; Pi.inner = 512;
        const bool rej = !pouw::verify_gemm_v2(Pi, A, B, C);
        const bool pays_zero = pouw::weight_checked(1, 1, 512, A.size(), B.size(),
                                                    C.size(), 1) == 0;
        std::printf("[R2] inflation label (1,1,512): verify %s | weight_checked %s\n",
                    rej ? "REJECT" : "ACCEPT!!", pays_zero ? "0" : "NONZERO!!");
        CHECK(rej, "R2 inflation label cannot verify");
        CHECK(pays_zero, "R2 inflation label earns nothing");
    }

    // ══ [R3] truncated arrays: equality-checked in BOTH directions ══
    {   std::vector<fp::fe> A15(A.begin(), A.begin() + (n*n - 1));
        const bool rej_short = !pouw::verify_gemm_v2(Ph, A15, B, C);
        std::vector<fp::fe> Abig(n*n + 1, fp::fe_one());
        const bool rej_big = !pouw::verify_gemm_v2(Ph, Abig, B, C);
        std::printf("[R3] truncated A (63 elems): %s | oversized A (65 elems): %s\n",
                    rej_short ? "REJECT" : "ACCEPT!!", rej_big ? "REJECT" : "ACCEPT!!");
        CHECK(rej_short, "R3 truncated arrays rejected");
        CHECK(rej_big, "R3 oversized arrays rejected");
    }

    // ══ [R5] the dims are FS-BOUND - a relabel changes the challenges ══
    {   fp::fe g1{}, d1{}, g2{}, d2{};
        pouw::fs_challenges(Ph.comA, Ph.comB, Ph.comC, n, n, n, g1, d1);
        pouw::fs_challenges(Ph.comA, Ph.comB, Ph.comC, n, n, 2*n, g2, d2);
        const bool shape_moves_fs = !sc::feq(g1, g2) || !sc::feq(d1, d2);
        // the full kill: relabel an honest proof onto a SHAPE-CONSISTENT pair
        // of arrays of a DIFFERENT shape -> the FS recompute breaks the
        // transcript even where the gate would pass.
        constexpr unsigned m = 4;
        std::vector<fp::fe> A2(m*m), B2(m*m), C2(m*m);
        fill(A2, 61); fill(B2, 63);
        for (unsigned i = 0; i < m; ++i)
            for (unsigned j = 0; j < m; ++j) {
                fp::fe acc = fp::fe_zero();
                for (unsigned k = 0; k < m; ++k)
                    acc = fp::fe_add(acc, fp::fe_mul(A2[i*m+k], B2[k*m+j]));
                C2[i*m+j] = acc;
            }
        const pouw::GemmProofV2 P2 = pouw::prove_gemm_v2(A2, B2, C2, m, m, m);
        pouw::GemmProofV2 P2r = P2;                 // relabel 4x4x4 -> 2x4x8
        P2r.rows = 2; P2r.cols = 4; P2r.inner = 8;  // 2*8==16 == 4*4? sizes match m*m=16? NO:
        // (2,4,8) demands 16/32/16 elements; the (4,4,4) arrays are 16/16/16
        // -> the GATE fires here; the FS law is the second lock behind it.
        const bool rej2 = !pouw::verify_gemm_v2(P2r, A2, B2, C2);
        std::printf("[R5] shape-bound FS: challenges move with dims %s | "
                    "relabel(2,4,8) rejected %s\n",
                    shape_moves_fs ? "YES" : "NO", rej2 ? "YES" : "NO");
        CHECK(shape_moves_fs, "R5 challenges depend on the declared shape");
        CHECK(rej2, "R5 relabeled proof rejected");
    }

    // ══ [R6] overflow-scale dims: u64 products, no wrap-into-accept ══
    {   const unsigned big = 1u << 16;
        const bool ctrl_ok = pouw::verify_gemm_v2(Ph, A, B, C);   // control
        pouw::GemmProofV2 Po = Ph; Po.rows = big; Po.cols = big; Po.inner = big;
        const bool rej_big = !pouw::verify_gemm_v2(Po, A, B, C);
        const bool pays_zero = pouw::weight_checked(big, big, big,
                                    A.size(), B.size(), C.size(), 1) == 0;
        std::printf("[R6] overflow-scale dims (2^16)^2: control %s | big-label %s | "
                    "weight %s\n",
                    ctrl_ok ? "ACCEPT" : "REJECT!!",
                    rej_big ? "REJECT" : "ACCEPT!!", pays_zero ? "0" : "NONZERO!!");
        CHECK(ctrl_ok, "R6 control still accepts");
        CHECK(rej_big, "R6 overflow-scale label rejected (u64-safe, no wrap)");
        CHECK(pays_zero, "R6 overflow-scale label earns nothing");
        CHECK(pouw::mac_count(big, big, big) ==
              (std::uint64_t)big * big * big, "R6 mac_count is u64-exact");
    }

    // ══ [R7] the OUTPUT rides the registration - the v2-only hole pinned ══
    {   constexpr unsigned t = 4;
        std::vector<fp::fe> A3(t*t), B3(t*t), C3(t*t);
        fill(A3, 71); fill(B3, 73);
        for (unsigned i = 0; i < t; ++i)
            for (unsigned j = 0; j < t; ++j) {
                fp::fe acc = fp::fe_zero();
                for (unsigned k = 0; k < t; ++k)
                    acc = fp::fe_add(acc, fp::fe_mul(A3[i*t+k], B3[k*t+j]));
                C3[i*t+j] = acc;
            }
        const std::uint64_t* ORD = golden::VESTA_PED_ORDER;
        const std::uint64_t R_PUB[4] = {0xC0FFEEull, 1, 2, 3};
        const g2v::PtV rA = pedv::commit_vec(A3, R_PUB, ORD);
        const g2v::PtV rB = pedv::commit_vec(B3, R_PUB, ORD);
        const g2v::PtV rC = pedv::commit_vec(C3, R_PUB, ORD);
        auto Pq = pouw::prove_gemm_v2(A3, B3, C3, t, t, t);
        const bool v3_ok = pouw::verify_gemm_v3(Pq, A3, B3, C3, rA, rB, rC, R_PUB, ORD);
        // (a) SOUNDNESS PIN: the v2 chain's sumcheck identity binds C to the
        // witness — a fabricated output (not AxB) dies inside plain v2.
        // The review's exploit class was the ZERO shape (zero folds, zero
        // claim - the identity holds trivially); the shape gate kills it.
        std::vector<fp::fe> C3t = C3;
        C3t[0] = fp::fe_add(C3[0], fp::fe_one());
        auto Pt = pouw::prove_gemm_v2(A3, B3, C3t, t, t, t);
        const bool v2_identity = !pouw::verify_gemm_v2(Pt, A3, B3, C3t);
        // (b) THE regC GAP: the OLD v3 law (A,B-only registration) accepted
        // an HONEST proof over a SUBSTITUTED output — real work (C3 IS A3xB3)
        // but NOT the registered model's output (the model computes with Bx).
        std::vector<fp::fe> Bx(t*t); fill(Bx, 79);
        std::vector<fp::fe> Cx(t*t);
        for (unsigned i = 0; i < t; ++i)
            for (unsigned j = 0; j < t; ++j) {
                fp::fe acc = fp::fe_zero();
                for (unsigned k = 0; k < t; ++k)
                    acc = fp::fe_add(acc, fp::fe_mul(A3[i*t+k], Bx[k*t+j]));
                Cx[i*t+j] = acc;
            }
        const g2v::PtV rC_model = pedv::commit_vec(Cx, R_PUB, ORD);
        const bool old_v3_hole =
            pouw::ped_eq(pedv::commit_vec(A3, R_PUB, ORD), rA) &&
            pouw::ped_eq(pedv::commit_vec(B3, R_PUB, ORD), rB) &&
            pouw::verify_gemm_v2(Pq, A3, B3, C3);
        const bool v3_rej = !pouw::verify_gemm_v3(Pq, A3, B3, C3, rA, rB, rC_model, R_PUB, ORD);
        std::printf("[R7a] fabricated output dies in the v2 identity: %s\n",
                    v2_identity ? "YES" : "NO");
        std::printf("[R7b] old v3 law accepted the SUBSTITUTED output (real work, "
                    "wrong model): %s | v3+regC: %s\n",
                    old_v3_hole ? "ACCEPTS" : "rejects",
                    v3_rej ? "REJECT" : "ACCEPT!!");
        std::printf("[R8] honest external flow (verifier never multiplies): %s\n",
                    v3_ok ? "ACCEPT" : "REJECT!!");
        CHECK(v2_identity, "R7a the v2 identity rejects a fabricated output");
        CHECK(old_v3_hole, "R7b the OLD v3 law accepted a substituted output (pinned)");
        CHECK(v3_rej, "R7b v3+regC rejects the substituted output");
        CHECK(v3_ok, "R8 honest external submission accepted");
    }

    // ══ [R9] mempool execute_batch ATOMICITY (DEF-412) ══
    {   namespace fs2 = std::filesystem;
        const std::string dir = "build/review_vault_mempool";
        fs2::remove_all(dir);
        smt::Vault vault;
        CHECK(vault.open(dir), "R9 vault opens");
        smt::Updater up(vault);
        const fp::fe alice  = smt::key_from_pk(fp::fe_zero(), keyed(0xA1));
        const fp::fe victim = smt::key_from_pk(fp::fe_zero(), keyed(0xB2));
        const fp::fe bob    = smt::key_from_pk(fp::fe_zero(), keyed(0xB3));
        const fp::fe twin   = index_twin(victim);
        CHECK(smt::index_of(twin) == smt::index_of(victim), "R9 twin shares the index");
        CHECK(!(fp::fe_to_canonical(twin).l == fp::fe_to_canonical(victim).l),
              "R9 twin is a DIFFERENT key");
        CHECK(smt::index_of(alice) != smt::index_of(victim), "R9 sender index distinct");
        auto r1 = up.set_account(vault.latest_root(), alice, {1000, false, 0, 0});
        auto r2 = up.set_account(r1.new_root, victim, {77, false, 0, 0});
        CHECK(vault.fork_epoch(r2.new_root), "R9 seed commit");
        const smt::Handle root0 = vault.latest_root();

        mempool::Mempool pool;
        pool.push({alice, twin, 300, 10, 1});      // recipient = index collision
        std::vector<mempool::Transaction> done;
        std::vector<mempool::TxError> st;
        const smt::Handle root1 = pool.execute_batch(vault, root0, done, st);
        CHECK(st.size() == 1 && st[0] == mempool::TxError::MALFORMED,
              "R9 collision tx reported MALFORMED");
        CHECK(root1 == root0, "R9 ATOMIC: recipient fault leaves the root unmoved");
        smt::AccountState a{};
        CHECK(mempool::lookup_account(vault, root1, alice, a) &&
              a.bal_mag == 1000 && a.nonce == 0,
              "R9 ATOMIC: the debit is NOT applied to the rejected tx");
        std::printf("[R9] collision recipient: MALFORMED, root %s, debit %s\n",
                    root1 == root0 ? "UNMOVED" : "MOVED!!",
                    (a.bal_mag == 1000 && a.nonce == 0) ? "NOT APPLIED" : "APPLIED!!");

        // control: the honest recipient still executes (no collateral damage
        // from the faulted attempt - the tentative spine is unreachable)
        mempool::Mempool p2;
        p2.push({alice, bob, 100, 5, 1});
        std::vector<mempool::Transaction> done2;
        std::vector<mempool::TxError> st2;
        const smt::Handle root2 = p2.execute_batch(vault, root1, done2, st2);
        CHECK(st2.size() == 1 && st2[0] == mempool::TxError::OK, "R9 control tx OK");
        CHECK(root2 != root1, "R9 control advances the root");
        CHECK(mempool::lookup_account(vault, root2, alice, a) &&
              a.bal_mag == 895 && a.nonce == 1, "R9 control applied exactly once");
        std::printf("[R9] control: OK, alice 1000 -> %llu (nonce 1) - no collateral\n",
                    (unsigned long long)a.bal_mag);
    }

    // ══ [R10] fold f_exec ATOMICITY (DEF-413) - first f_exec coverage ══
    {   namespace fs2 = std::filesystem;
        const std::string dir = "build/review_vault_fold";
        fs2::remove_all(dir);
        smt::Vault vault;
        CHECK(vault.open(dir), "R10 vault opens");
        smt::Updater up(vault);
        const fp::fe alice2  = smt::key_from_pk(fp::fe_zero(), keyed(0xC1));
        const fp::fe victim2 = smt::key_from_pk(fp::fe_zero(), keyed(0xD2));
        const fp::fe bob2    = smt::key_from_pk(fp::fe_zero(), keyed(0xD3));
        const fp::fe twin2   = index_twin(victim2);
        auto r1 = up.set_account(vault.latest_root(), alice2, {500, false, 0, 0});
        auto r2 = up.set_account(r1.new_root, victim2, {9, false, 0, 0});
        CHECK(vault.fork_epoch(r2.new_root), "R10 seed commit");
        fold::FoldState fs{vault.latest_root(), fp::fe_zero()};

        const fold::DecreeEntry cursed{
            alice2, twin2, fold::pt_hash_of(100, 0, 1), 100, 0, 1, fold::Status::EXEC};
        const fp::fe digest_before = fs.digest;
        const smt::Handle root_before = fs.state_root;
        const fold::Verdict v1 = fold::f_exec(vault, fs, cursed);
        CHECK(v1 == fold::Verdict::REJECT_INSOLVENT, "R10 cursed decree rejected");
        CHECK(fs.state_root == root_before, "R10 ATOMIC: state_root unmoved");
        CHECK(fp::fe_to_canonical(fs.digest).l == fp::fe_to_canonical(digest_before).l,
              "R10 ATOMIC: digest unmoved");
        std::printf("[R10] cursed decree: verdict REJECT_INSOLVENT, state %s, digest %s\n",
                    fs.state_root == root_before ? "UNMOVED" : "MOVED!!",
                    fp::fe_to_canonical(fs.digest).l == fp::fe_to_canonical(digest_before).l
                        ? "UNMOVED" : "MOVED!!");

        const fold::DecreeEntry honest{
            alice2, bob2, fold::pt_hash_of(50, 0, 1), 50, 0, 1, fold::Status::EXEC};
        const fold::Verdict v2 = fold::f_exec(vault, fs, honest);
        CHECK(v2 == fold::Verdict::OK_EXEC, "R10 honest decree executes");
        CHECK(fs.state_root != root_before, "R10 honest decree advances state");
        smt::AccountState a2{};
        CHECK(mempool::lookup_account(vault, fs.state_root, alice2, a2) &&
              a2.bal_mag == 450 && a2.nonce == 1, "R10 honest debit applied once");
        std::printf("[R10] honest decree: OK_EXEC, alice2 500 -> %llu (nonce 1)\n",
                    (unsigned long long)a2.bal_mag);
    }

    // ══ [R11] weight_checked zero classes ══
    {   const bool z1 = pouw::weight_checked(0, 0, 64, 8, 8, 8, 1) == 0;
        const bool z2 = pouw::weight_checked(4, 4, 0, 16, 16, 16, 1) == 0;
        const bool ok1 = pouw::weight_checked(4, 4, 4, 16, 16, 16, 2) == 128;
        const bool mismatch = pouw::weight_checked(4, 4, 4, 16, 16, 15, 1) == 0;
        std::printf("[R11] zero-dims %s | zero-inner %s | honest 4x4x4 x2 == 128 %s | "
                    "size-mismatch %s\n",
                    z1 ? "0" : "NONZERO!!", z2 ? "0" : "NONZERO!!",
                    ok1 ? "YES" : "NO", mismatch ? "0" : "NONZERO!!");
        CHECK(z1 && z2 && ok1 && mismatch, "R11 the reward law pays exactly the truth");
    }

    if (failures) { std::printf("\n%d FAILURE(S) IN STEP 71\n", failures); return 1; }
    std::printf("step71 conformance: ALL GREEN - the external-review class is "
                "closed at the law level (shape gate, FS-bound dims, MAC-count "
                "reward, registered output, transactional execution)\n");
    return 0;
}
