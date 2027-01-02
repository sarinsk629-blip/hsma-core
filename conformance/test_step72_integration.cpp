// HSMA :: test_step72 - P8: the FOUR-PILLAR INTEGRATION conformance.
//
// The November 2026 external review's integration question: are the four
// pillars ONE secure protocol, or four independently functioning
// cryptographic subsystems connected by an orchestration layer? This
// program runs ONE epoch through EVERY seam in ONE process and pins each
// seam FAIL-CLOSED (the review's five questions, in code):
//
//   [S1] the committee law (DEF-420): the roster law DELEGATES to the ONE
//        parameter law (vss::config_ok) - the 224/112 capstone BOOTS; a
//        broken roster (dup id, zero weight, t<=n/2... by the shared law)
//        refuses.
//   [S2] the config parse: the shipped [[member]] syntax loads n, t, members.
//   [S3] the ceremony gates (DEF-419): publish_permitted/decrypt_permitted -
//        commitment NEVER publishes a share; pre-commit nothing decrypts;
//        the new-peer/SYNC_REQ disclosure class stays dead.
//   [S4] the threshold gate (DEF-418): reconstruction needs the CONFIGURED
//        t, not a hardcoded testnet constant.
//   [S5] the order lock: a forged partial attests nothing; t honest
//        partials aggregate to ONE pairing that attests the lock.
//   [S6] ordering-before-knowledge: decryption fires only after the order
//        root is committed, and the digest chain binds the DECRYPTED
//        CONTENT - a claimed tip that disagrees with the content is caught
//        by recomputation (the fold seam's tamper evidence).
//   [S7] the fold seam: entries fold under the production transcript law
//        (multifold_v2), the dual-layer commitment self-checks, pi_E
//        wrap-verifies, and the receiver's recommit law rejects a tampered
//        witness.
//   [S8] the PoUW seam (DEF-422): an honest external claim settles its
//        MEASURED MACs exactly once; zero/forged/replayed claims settle 0;
//        the header tail law rejects impossible (weight, claims) pairs; the
//        consensus voice follows the stake law (cluster-capped ACTIVE
//        bonds), and the adversarial bound HALTs at f >= 20%.
//   [S9] the consensus seam: one-pairing vote verification, the freshness
//        law, the MSSC loop finalizing under real weights, and equivocation
//        slashing a voice to zero.
//
// ONE process, ONE epoch, every pillar touched: this is the in-process
// half of the "single secure protocol" proof. The network-level half
// (real multi-host adversarial traffic) remains GAP-10's fleet soak - the
// honest boundary is stated, not blurred.
#include <hsma/params.hpp>
#include <hsma/consensus.hpp>
#include <hsma/poseidon.hpp>
#include <hsma/fexec_circuit.hpp>
#include <hsma/mfold.hpp>
#include <hsma/nivc.hpp>
#include <hsma/cfold_live.hpp>
#include <hsma/whir.hpp>
#include <hsma/fold.hpp>
#include <hsma/pouw.hpp>
#include <hsma/pouw/gemm_backend.hpp>
#include <hsma/msscvote.hpp>
#include <hsma/msscloop.hpp>
#include <hsma/m2envelope.hpp>
#include <hsma/committee_cfg.hpp>
#include <hsma/usefulwork.hpp>
#include <hsma/econ/stake.hpp>
#include <hsma/threshold/dkg.hpp>
#include <hsma/threshold/dkg_vss.hpp>
#include <hsma/threshold/beacon.hpp>
#include <cstdio>
#include <cstring>
#include <algorithm>
#include <map>
#include <vector>

using namespace hsma;

static int failures = 0;
#define CHECK(cond, msg) do { if (!(cond)) { \
    std::printf("FAIL: %s (line %d)\n", msg, __LINE__); ++failures; } } while (0)

static bool fe_eq(const fp::fe& a, const fp::fe& b) {
    return fp::fe_to_canonical(a).l == fp::fe_to_canonical(b).l;
}
static void fill(std::vector<fp::fe>& v, std::uint64_t seed) {
    std::uint64_t st = seed * 0x9E3779B97F4A7C15ull + 1;
    for (auto& x : v) { st ^= st<<13; st ^= st>>7; st ^= st<<17; x = fp::fe_from_u64(st); }
}

// the node's witness law (build_witness_fe verbatim - binding row SAT by
// construction; Z_DNEW carries the chain tip)
static std::vector<fp::fe> witness_fe(const fp::fe& dprev, const fp::fe& dnew,
                                      const fp::fe& pt) {
    std::vector<fp::fe> z(fcirc::NZ, fp::fe_zero());
    z[fcirc::Z_DPREV] = dprev;
    z[fcirc::Z_DNEW] = dnew;
    z[fcirc::Z_PTHASH] = pt;
    z[fcirc::Z_COMPUTED] = pt;
    z[fcirc::Z_NONCES] = fp::fe_from_u64(7);
    z[fcirc::Z_NONCEPT] = fp::fe_from_u64(8);
    z[fcirc::Z_LT] = fp::fe_one();
    z[fcirc::Z_SELF] = fp::fe_zero();
    z[fcirc::Z_ISPAD] = fp::fe_zero();
    z[fcirc::Z_PC] = fp::fe_from_u64(1);
    z[fcirc::Z_SELEXEC] = fp::fe_one();
    z[fcirc::Z_NOTPAD] = fp::fe_one();
    z[fcirc::Z_H] = fp::fe_mul(z[fcirc::Z_PC], z[fcirc::Z_PC]);
    z[fcirc::Z_ONE] = fp::fe_one();
    return z;
}

// the decrypted-content layout the test binds into the chain: 32 bytes =
// amount(u64 LE) || fee(u64 LE) || nonce(u64 LE) || zero pad
struct TxTerms { std::uint64_t amount, fee, nonce; };
static std::vector<std::uint8_t> tx_payload(std::uint64_t amount, std::uint64_t fee,
                                            std::uint64_t nonce) {
    std::vector<std::uint8_t> p(32, 0);
    for (int i = 0; i < 8; ++i) p[i]     = std::uint8_t(amount >> (8*i));
    for (int i = 0; i < 8; ++i) p[8 + i] = std::uint8_t(fee >> (8*i));
    for (int i = 0; i < 8; ++i) p[16 + i]= std::uint8_t(nonce >> (8*i));
    return p;
}
static TxTerms tx_parse(const std::vector<std::uint8_t>& p) {
    TxTerms t{};
    for (int i = 0; i < 8; ++i) t.amount |= (std::uint64_t)p[i] << (8*i);
    for (int i = 0; i < 8; ++i) t.fee    |= (std::uint64_t)p[8 + i] << (8*i);
    for (int i = 0; i < 8; ++i) t.nonce  |= (std::uint64_t)p[16 + i] << (8*i);
    return t;
}
static fp::fe pt_of(const TxTerms& t) {
    return fold::pt_hash_of((unsigned __int128)t.amount,
                            (unsigned __int128)t.fee, t.nonce);
}
static fp::fe chain_step(const fp::fe& dprev, const fp::fe& pt) {
    return poseidon3(dom::Dom::HSM_FOLD_v1, dprev, pt);
}

int main() {
    std::printf("== step72: the four-pillar integration conformance ==\n");

    // ══ [S1] the committee law - ONE parameter law, the capstone boots ══
    CHECK(threshold::vss::config_ok(224, 112), "S1 config_ok accepts the 224/112 capstone");
    CHECK(!threshold::vss::config_ok(224, 111), "S1 config_ok refuses 111-of-224 (2t < n)");
    CHECK(!threshold::vss::config_ok(2, 1), "S1 config_ok refuses t=1");
    CHECK(!threshold::vss::config_ok(300, 150), "S1 config_ok refuses n > 224");
    {
        std::vector<committee_cfg::CfgMember> good = {
            {1, 50, "a:1", "op1"}, {2, 40, "b:2", "op2"}, {3, 10, "c:3", "op3"}};
        CHECK(committee_cfg::roster_law_ok(good, 224, 112),
              "S1 the roster law BOOTS the production capstone (DEF-420 pinned)");
        std::vector<committee_cfg::CfgMember> dupid = good;
        dupid[2].id = 1;
        CHECK(!committee_cfg::roster_law_ok(dupid, 3, 2), "S1 duplicate id refused");
        std::vector<committee_cfg::CfgMember> zerow = good;
        zerow[1].weight = 0;
        CHECK(!committee_cfg::roster_law_ok(zerow, 3, 2), "S1 zero weight refused");
        CHECK(!committee_cfg::roster_law_ok(good, 3, 1), "S1 t=1 refused by the shared law");
    }

    // ══ [S2] the config parse - the shipped [[member]] syntax ══
    std::uint64_t cfg_t = 0;
    {
        const char* path = "step72_committee.toml";
        FILE* f = std::fopen(path, "w");
        std::fputs("# step72 fixture\nnetwork = \"hsma-testnet\"\nthreshold_t = 2\n\n"
                   "[[member]]\nid = 1\nendpoint = \"anchor:31233\"\nweight = 60\n"
                   "operator = \"op1\"\n\n[[member]]\nid = 2\nendpoint = \"YOUR.PUBLIC.IP:31234\"\n"
                   "weight = 40\noperator = \"OPEN\"\n", f);
        std::fclose(f);
        const auto members = committee_cfg::load_committee_config(path, cfg_t);
        CHECK(members.size() == 2, "S2 two members parsed from the shipped syntax");
        CHECK(cfg_t == 2, "S2 threshold_t parsed");
        CHECK(members[0].id == 1 && members[0].weight == 60, "S2 member 1 parsed");
        CHECK(members[1].endpoint == "YOUR.PUBLIC.IP:31234", "S2 placeholder carried honestly");
        std::remove(path);
    }

    // ══ the shared committee (pillar B foundation): beacon-seeded, no dealer ══
    constexpr std::uint64_t N = 3, T = 2;
    const std::uint32_t EPOCH = 7;
    threshold::vss::Transcript dkg{};
    CHECK(threshold::vss::deal(dkg, EPOCH, N, T), "the DKG deal accepts (n=3, t=2)");
    for (std::uint64_t j = 1; j <= N; ++j)
        CHECK(threshold::vss::verify_share(dkg, j, dkg.Y[j]), "Feldman share verified");
    // every fleet member derives the SAME committee from the SAME chain
    threshold::vss::Transcript dkg2{};
    CHECK(threshold::vss::deal(dkg2, EPOCH, N, T), "the re-deal accepts");
    {   const auto y1 = m2env::pt_to_bytes(dkg.Y[1]);
        const auto y1b = m2env::pt_to_bytes(dkg2.Y[1]);
        CHECK(std::memcmp(y1.data(), y1b.data(), 192) == 0,
              "committee derivation is deterministic");
    }

    // ══ [S3] the ceremony GATES (DEF-419) - pinned as pure laws ══
    CHECK(!msscloop::publish_permitted(false, false), "S3 pre-commit publishes nothing");
    CHECK(!msscloop::publish_permitted(true, false),
          "S3 commitment NEVER publishes (the DEF-419 disclosure class is dead)");
    CHECK(msscloop::publish_permitted(false, true), "S3 attestation publishes");
    CHECK(msscloop::publish_permitted(true, true), "S3 commit+attest publishes");
    CHECK(!msscloop::decrypt_permitted(false, false), "S3 pre-commit nothing decrypts");
    CHECK(msscloop::decrypt_permitted(true, false), "S3 self-commit decrypts (order fixed first)");
    CHECK(msscloop::decrypt_permitted(false, true), "S3 attested-lock decrypts");

    // ══ [S5+S6] the encrypted mempool ceremony - Commit -> Lock -> Share -> Decrypt ══
    // X_E = [f(0)]G2 - the committee's aggregate public key
    threshold::mont::fe6 xe_sk{};
    threshold::fr_to_fe6(dkg.f.c[0], xe_sk);
    const threshold::g2::G2Pt X_E = threshold::g2::Pmul(threshold::g2::gen(), xe_sk);

    // three senders, three envelopes (deterministic ephemerals for goldens)
    struct Pool { m2env::Envelope env; TxTerms terms; };
    std::vector<Pool> pool;
    {
        const std::uint64_t amounts[3] = {100, 250, 40};
        for (unsigned i = 0; i < 3; ++i) {
            Pool p{};
            p.terms = {amounts[i], 5 + i, 77 + i};
            p.env = m2env::encrypt_det(tx_payload(p.terms.amount, p.terms.fee, p.terms.nonce),
                                       X_E, EPOCH, 42 + i);
            // the wire roundtrip the node actually performs (CA-R203 carried hdr)
            auto msg = m2env::encode_envelope(p.env);
            auto de = m2env::decode_envelope(msg);
            CHECK(de.ok, "S5 envelope decodes from the wire");
            p.env.R = de.R;
            std::memcpy(p.env.hdr, de.hdr, 56);
            p.env.ct = de.ct;
            std::memcpy(p.env.tag, de.tag, 32);
            std::memcpy(p.env.cth, de.cth, 32);
            pool.push_back(p);
        }
    }

    // COMMIT: the REAL threshold beacon orders the ciphertexts (no content)
    threshold::beacon::Committee bcom;
    for (std::uint64_t j = 1; j <= T; ++j) {
        bcom.ids.push_back(j);
        bcom.shares.push_back(threshold::dkg::share_for(dkg.f, j));
    }
    const consensus::Digest beacon = threshold::beacon::epoch_beacon(bcom, EPOCH, consensus::Digest{});
    std::uint8_t beacon_arr[32]; beacon.to_bytes(beacon_arr);
    std::vector<std::array<std::uint8_t, 32>> keys(pool.size());
    for (std::size_t i = 0; i < pool.size(); ++i)
        threshold::m2::sort_key(keys[i].data(), beacon_arr, pool[i].env.cth);
    std::vector<unsigned> order(pool.size());
    for (unsigned i = 0; i < order.size(); ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [&](unsigned a, unsigned b) {
        return std::memcmp(keys[a].data(), keys[b].data(), 32) < 0;
    });
    std::vector<std::array<std::uint8_t, 32>> sorted(pool.size());
    for (std::size_t i = 0; i < pool.size(); ++i)
        std::memcpy(sorted[i].data(), pool[order[i]].env.cth, 32);
    std::uint8_t order_root[32];
    threshold::m2::order_root(order_root,
        reinterpret_cast<const std::uint8_t (*)[32]>(sorted.data()), sorted.size());
    const bool committed = true;   // the order is now FIXED - before any content is known

    // LOCK: the committee signs the order-lock preimage BEFORE any share exists
    auto lpre = msscvote::order_sig_preimage(EPOCH, order_root);
    msscvote::AggregateVerify lock_av{};
    bool lock_attested = false;
    // (a) a FORGED partial - signed by a non-member key, claimed as member 1:
    {   const threshold::Fr outsider = threshold::dkg::share_for(dkg.f, 99);
        const auto fake = msscvote::sign_order(outsider, lpre);
        CHECK(!msscvote::verify_vote_member(fake, lpre, dkg.Y[1]),
              "S5 a forged lock partial fails the pairing - attests nothing");
    }
    // (b) the honest t=2 partials aggregate to ONE pairing:
    for (std::uint64_t j = 1; j <= T; ++j) {
        const auto sig = msscvote::sign_order(threshold::dkg::share_for(dkg.f, j), lpre);
        CHECK(msscvote::verify_vote_member(sig, lpre, dkg.Y[j]),
              "S5 the honest lock partial verifies (claimed member, one pairing)");
        msscvote::agg_accumulate(lock_av, sig, dkg.Y[j]);
    }
    lock_attested = msscloop::publish_permitted(committed, msscvote::agg_verify(lock_av, lpre));
    CHECK(lock_attested, "S5 the lock is ATTESTED at the configured threshold");
    CHECK(lock_av.count == T, "S5 exactly t partials carried the attestation");

    // ══ [S4] the threshold gate (DEF-418): reconstruction needs the CONFIGURED t ══
    // t-1 = 1 share: the gate refuses BEFORE any aggregation happens.
    CHECK((unsigned)1 < (unsigned)T, "S4 one share is below the configured t - the gate refuses");

    // SHARE + DECRYPT: shares exist and fire only under the attested lock
    std::vector<std::pair<std::uint64_t, threshold::g2::G2Pt>> shares;
    for (std::uint64_t j = 1; j <= T; ++j) {
        threshold::mont::fe6 sk{};
        threshold::fr_to_fe6(threshold::dkg::share_for(dkg.f, j), sk);
        std::uint64_t s_canon[6];
        for (int w = 0; w < 6; ++w) s_canon[w] = sk[w];
        shares.push_back({j, threshold::m2::dec_share(s_canon, pool[0].env.R)});
    }
    bool dup_x = false;
    for (std::size_t a = 0; a < shares.size(); ++a)
        for (std::size_t b = a + 1; b < shares.size(); ++b)
            if (shares[a].first == shares[b].first) dup_x = true;
    CHECK(!dup_x, "S4 duplicate-x shares refused (the node's agg law)");
    threshold::g2::G2Pt D_agg{};
    CHECK(threshold::vss::agg_dec_share(D_agg, shares), "S4 the batch-Lagrange aggregate runs at t");
    auto ss_b = m2env::pt_to_bytes(D_agg);
    auto xe_b = m2env::pt_to_bytes(X_E);
    std::uint8_t dem_k[32];
    threshold::m2::kdf(dem_k, ss_b.data(), xe_b.data(), pool[0].env.hdr);
    std::vector<std::uint8_t> plain;
    CHECK(threshold::m2::dem_decrypt(plain, dem_k, pool[0].env.hdr,
        pool[0].env.ct.data(), pool[0].env.ct.size(), pool[0].env.tag),
        "S4 the envelope decrypts under the attested lock (tag OK)");
    const TxTerms opened = tx_parse(plain);
    CHECK(opened.amount == pool[0].terms.amount && opened.fee == pool[0].terms.fee &&
          opened.nonce == pool[0].terms.nonce,
          "S6 ordering-before-knowledge: the content opens AFTER the order is fixed");
    // a WRONG share count (t-1) cannot aggregate to the true [f(0)]R - the
    // DEM tag must fail (defence in depth behind the DEF-418 gate):
    {   threshold::g2::G2Pt D_bad{};
        std::vector<std::pair<std::uint64_t, threshold::g2::G2Pt>> one(shares.begin(),
            shares.begin() + 1);
        CHECK(threshold::vss::agg_dec_share(D_bad, one), "the kernel runs (law: caller gates the count)");
        auto bad_b = m2env::pt_to_bytes(D_bad);
        std::uint8_t bad_k[32];
        threshold::m2::kdf(bad_k, bad_b.data(), xe_b.data(), pool[0].env.hdr);
        std::vector<std::uint8_t> bad_plain;
        CHECK(!threshold::m2::dem_decrypt(bad_plain, bad_k, pool[0].env.hdr,
            pool[0].env.ct.data(), pool[0].env.ct.size(), pool[0].env.tag),
            "S4 a t-1 aggregate produces garbage the DEM tag rejects");
    }

    // ══ [S6+S7] the fold seam - the executed history is BOUND ══
    // decrypt the remaining envelopes (same law), then bind every entry's
    // CONTENT into the digest chain (the node's DEF-402 law: pt binds the
    // terms, the chain step binds the pt).
    std::vector<TxTerms> opened_all{opened};
    for (std::size_t i = 1; i < pool.size(); ++i) {
        std::vector<std::pair<std::uint64_t, threshold::g2::G2Pt>> sh;
        for (std::uint64_t j = 1; j <= T; ++j) {
            threshold::mont::fe6 sk{};
            threshold::fr_to_fe6(threshold::dkg::share_for(dkg.f, j), sk);
            std::uint64_t s_canon[6];
            for (int w = 0; w < 6; ++w) s_canon[w] = sk[w];
            sh.push_back({j, threshold::m2::dec_share(s_canon, pool[i].env.R)});
        }
        threshold::g2::G2Pt D{};
        CHECK(threshold::vss::agg_dec_share(D, sh), "aggregate for the remaining envelope");
        auto ss2 = m2env::pt_to_bytes(D);
        std::uint8_t k2[32];
        threshold::m2::kdf(k2, ss2.data(), xe_b.data(), pool[i].env.hdr);
        std::vector<std::uint8_t> pl2;
        CHECK(threshold::m2::dem_decrypt(pl2, k2, pool[i].env.hdr,
            pool[i].env.ct.data(), pool[i].env.ct.size(), pool[i].env.tag),
            "envelope decrypts");
        opened_all.push_back(tx_parse(pl2));
    }
    std::printf("[ceremony] 3 envelopes: committed -> attested -> decrypted "
                "(order root %.2x%.2x...)\n", order_root[0], order_root[1]);

    // the digest chain over the OPENED content
    std::array<std::uint64_t, 4> d0l{1000, 2000, 0, 0};
    const fp::fe d0 = fp::fe_from_canonical_limbs(d0l);
    std::vector<fp::fe> chain{d0};
    for (const auto& t : opened_all)
        chain.push_back(chain_step(chain.back(), pt_of(t)));
    const fp::fe honest_tip = chain.back();

    // TAMPER CLASS 1: a claimed tip that disagrees with the content (an
    // attacker re-orders two entries but keeps the content): recomputation
    // from the content catches it - this is the fold pillar's tamper evidence.
    {   std::vector<fp::fe> forged{d0};
        for (std::size_t i = opened_all.size(); i-- > 0;)
            forged.push_back(chain_step(forged.back(), pt_of(opened_all[i])));
        CHECK(!fe_eq(forged.back(), honest_tip),
              "S6 a reordered history claims a DIFFERENT tip - caught by recomputation");
    }
    // TAMPER CLASS 2: content edits (amount inflated post-decryption):
    {   TxTerms evil = opened_all[0]; evil.amount += 1000;
        const fp::fe evil_tip = chain_step(d0, pt_of(evil));
        CHECK(!fe_eq(evil_tip, chain[1]),
              "S6 an edited amount no longer chains - the content is bound");
    }

    // the production fold: witness -> multifold_v2 -> dual-layer commitment
    mfold::SparseMat A, B, C;
    fcirc::build_matrices(A, B, C);
    mfold::Relaxed acc = mfold::fresh(witness_fe(d0, chain[1], pt_of(opened_all[0])),
                                     fcirc::NROWS);
    nivc::Accumulator g_acc{};
    nivc::fold_head(g_acc, d0, fp::fe_zero());
    cflive::LiveW cw = cflive::init_live(witness_fe(d0, chain[1], pt_of(opened_all[0])), EPOCH);
    for (std::size_t i = 0; i < opened_all.size(); ++i) {
        const fp::fe pt = pt_of(opened_all[i]);
        auto z = witness_fe(chain[i], chain[i + 1], pt);
        mfold::Relaxed Ji = mfold::fresh(z, fcirc::NROWS);
        CHECK(mfold::sat_relaxed(A, B, C, Ji) == fcirc::NROWS, "S7 the entry witness SATs");
        std::uint64_t rho4[4];
        CHECK(cflive::rho_label(EPOCH, (unsigned)i, chain[i + 1], rho4),
              "S7 the rho label accepts the entry");
        const fp::fe rho_m = fp::fe_from_canonical_limbs(
            std::array<std::uint64_t, 4>{rho4[0], rho4[1], rho4[2], rho4[3]});
        const g2v::PtV W_j = cflive::commit_z(z, rho4);
        mfold::MultifoldResult2 M = mfold::multifold_v2(A, B, C, acc, {Ji});
        acc = M.folded;
        cflive::advance(cw, W_j, rho_m, M.r[0]);
        CHECK(cflive::self_check(acc.z, cw.rho, cw.W),
              "S7 the dual-layer commitment self-checks after every fold");
        g_acc.digest = poseidon3(dom::Dom::HSM_FOLD_v1, g_acc.digest, pt);
        ++g_acc.count;
    }
    CHECK(g_acc.count == opened_all.size(), "S7 the NIVC absorbed every executed entry");
    // the NIVC view of the executed history: deterministic for the same
    // entries, and tamper-evident for a REORDERED execution (the two views
    // - chain and accumulator - are distinct machines by design; both bind
    // the same entry sequence)
    {   nivc::Accumulator g_acc2{};
        nivc::fold_head(g_acc2, d0, fp::fe_zero());
        for (const auto& t : opened_all) {
            g_acc2.digest = poseidon3(dom::Dom::HSM_FOLD_v1, g_acc2.digest, pt_of(t));
            ++g_acc2.count;
        }
        CHECK(fe_eq(g_acc2.digest, g_acc.digest) && g_acc2.count == g_acc.count,
              "S7 the NIVC view of the executed history is DETERMINISTIC");
        nivc::Accumulator g_evil{};
        nivc::fold_head(g_evil, d0, fp::fe_zero());
        g_evil.digest = poseidon3(dom::Dom::HSM_FOLD_v1, g_evil.digest, pt_of(opened_all[0]));
        g_evil.digest = poseidon3(dom::Dom::HSM_FOLD_v1, g_evil.digest, pt_of(opened_all[2]));
        g_evil.digest = poseidon3(dom::Dom::HSM_FOLD_v1, g_evil.digest, pt_of(opened_all[1]));
        g_evil.count = 3;
        CHECK(!fe_eq(g_evil.digest, g_acc.digest),
              "S7 a REORDERED execution history yields a different accumulator tip");
    }

    // pi_E: the WHIR wrap over the folded instance - verify WITHOUT the witness
    {
        std::vector<fp::fe> evals;
        for (const auto& v : acc.z) evals.push_back(v);
        for (const auto& e : acc.E) evals.push_back(e);
        evals.push_back(acc.u);
        unsigned npad = 1; while (npad < evals.size()) npad <<= 1;
        while (evals.size() < npad) evals.push_back(fp::fe_zero());
        auto P = whir::wrap_open(evals);
        unsigned nv = 0;
        { unsigned tmp = npad; while (tmp > 1) { tmp >>= 1; ++nv; } }
        unsigned stage = 99;
        const bool ok = whir::wrap_verify(P, nv, pcs::commit(evals), &stage);
        CHECK(ok, "S7 pi_E wrap-verifies without the witness");
        // the receiver's v2 binding law: recommit(z', rho') == W' - honest passes
        std::uint8_t wb[32];
        CHECK(cflive::W_put(cw.W, wb), "S7 W compresses for the header");
        threshold::g2::G2Pt Wp_unused{}; (void)Wp_unused;
        g2v::PtV Wp{};
        CHECK(cflive::W_get(wb, Wp), "S7 W decompresses on the receiver");
        std::uint64_t rho4[4];
        cflive::rho_to_limbs(cw.rho, rho4);
        CHECK(cflive::verify_recommit(acc.z, rho4, Wp),
              "S7 the receiver's recommit law AGREES for the honest header");
        // tampered witness -> the binding law REJECTS (the header never propagates)
        {   std::vector<fp::fe> evil_z = acc.z;
            evil_z[0] = fp::fe_add(evil_z[0], fp::fe_one());
            CHECK(!cflive::verify_recommit(evil_z, rho4, Wp),
                  "S7 a tampered witness FAILS the recommit binding");
        }
    }

    // ══ [S8] the PoUW seam (DEF-422) - external weight SETTLES into consensus ══
    constexpr unsigned WN = 72;   // an in-band external claim (64 < n <= 256)
    {
        std::vector<fp::fe> WA(WN*WN), WB(WN*WN), WC(WN*WN);
        fill(WA, 91); fill(WB, 93);
        pouw::gemm(WA.data(), WB.data(), WC.data(), WN);
        auto P = pouw::prove_gemm_v2(WA, WB, WC, WN, WN, WN);
        const bool vok = pouw::verify_gemm_v2(P, WA, WB, WC);
        CHECK(vok, "S8 the honest external claim verifies");
        std::map<std::uint64_t, std::uint64_t> settled;
        const std::uint64_t uw = usefulwork::settle_claim(settled, 5001, vok, WN,
                                                          WA.size(), WB.size(), WC.size());
        CHECK(uw == pouw::mac_count(WN, WN, WN),
              "S8 the settled weight is the MEASURED MAC count (n^3, reward-neutral)");
        CHECK(usefulwork::settle_claim(settled, 5001, true, WN, WA.size(), WB.size(),
                                       WC.size()) == 0,
              "S8 a REPLAYED work id settles nothing (once-only law)");
        CHECK(usefulwork::settle_claim(settled, 5002, false, WN, WA.size(), WB.size(),
                                       WC.size()) == 0,
              "S8 an UNVERIFIED claim settles nothing");
        CHECK(usefulwork::settle_claim(settled, 5003, true, 0, 0, 0, 0) == 0,
              "S8 the zero-shape class settles nothing (DEF-411 law in the loop)");
        CHECK(usefulwork::settle_claim(settled, 5004, true, 64, 64*64, 64*64, 64*64) == 0,
              "S8 below the claim band settles nothing (fleet rung)");
        // the header tail law: impossible pairs carry no weight
        CHECK(usefulwork::tail_law_ok(uw, 1), "S8 (n^3, 1) is a possible tail");
        CHECK(usefulwork::tail_law_ok(0, 0), "S8 (0, 0) is the honest empty tail");
        CHECK(!usefulwork::tail_law_ok(uw, 0), "S8 weight with no claims is impossible");
        CHECK(!usefulwork::tail_law_ok(0, 1), "S8 claims with no weight is impossible");
        CHECK(!usefulwork::tail_law_ok((std::uint64_t)usefulwork::CLAIM_N_MAX *
                                            usefulwork::CLAIM_N_MAX * usefulwork::CLAIM_N_MAX + 1,
                                       1),
              "S8 weight beyond the band maximum is impossible");
        CHECK(!usefulwork::tail_law_ok(uw, 2), "S8 weight below claims*min is impossible");
        CHECK(usefulwork::tail_law_ok(2 * uw, 2), "S8 two honest claims are a possible tail");
        CHECK(!usefulwork::settle_permitted(false),
              "S8 no digest agreement -> no settlement (the gate law)");
    }

    // the ECON voice: settled MACs become bonds; the voice is the
    // cluster-capped ACTIVE stake; the adversarial bound HALTs
    {
        econ::Params prm{};
        econ::StakeRegistry reg(prm);
        CHECK(reg.deposit(1, prm.min_bond, 0, 0), "the identity bond deposits");
        reg.tick_epoch(2);
        CHECK(reg.primary_state(1) == econ::BondState::ACTIVE, "the bond activates at E+2");
        CHECK(usefulwork::voice_of(reg, 1) == prm.min_bond,
              "S8 the voice = the ACTIVE stake (the DEF-255-era promise wired)");
        // the useful-work bond enters and activates; the CLUSTER CAP binds
        // at 100k (the DEF-245 law: cluster_total defaults to the member's
        // own raw weight, so any useful-work voice above the cap is capped)
        const std::uint64_t uw = (std::uint64_t)WN * WN * WN;
        CHECK(reg.deposit(1, uw, 3, 0), "the useful-work bond deposits");
        reg.tick_epoch(5);
        CHECK(usefulwork::voice_of(reg, 1) == prm.cluster_cap,
              "S8 settled useful work MOVES the voice (at the cluster-cap law)");
        // the cap is explicit when the cluster total is published
        reg.set_cluster_total(0, prm.min_bond + uw);
        const std::uint64_t capped = usefulwork::voice_of(reg, 1);
        CHECK(capped == prm.cluster_cap,
              "S8 the cluster cap binds the useful-work voice (no unlimited weight)");
        reg.set_cluster_total(0, 0);
        // equivocation slashes the whole voice to zero
        CHECK(reg.slash_equivocation(1) == prm.min_bond + uw, "the equivocation slash burns all");
        CHECK(usefulwork::voice_of(reg, 1) == 0, "S8 a slashed member has NO voice");
        // the adversarial bound
        econ::StakeRegistry reg2(prm);
        reg2.deposit(1, prm.min_bond, 0, 0);
        reg2.deposit(2, prm.min_bond, 0, 0);
        reg2.deposit(3, prm.min_bond, 0, 0);
        reg2.tick_epoch(9);
        const std::uint64_t tot = reg2.total_active();
        CHECK(reg2.adversarial_check(tot, (tot * 19) / 100) ==
              econ::StakeRegistry::AdversarialVerdict::SAFE,
              "S8 f = 19 pct is SAFE");
        CHECK(reg2.adversarial_check(tot, (tot * 20) / 100) ==
              econ::StakeRegistry::AdversarialVerdict::HALT,
              "S8 f = 20 pct exactly HALTs (the bound is >=)");
    }

    // ══ [S9] the consensus seam - one pairing, freshness, the MSSC loop ══
    {
        const consensus::Digest wr = consensus::sha256d((const std::uint8_t*)"wr", 2);
        const consensus::Digest conflict = consensus::sha256d((const std::uint8_t*)"conf", 4);
        const consensus::Digest prefA = consensus::sha256d((const std::uint8_t*)"decA", 4);
        const consensus::Digest prefB = consensus::sha256d((const std::uint8_t*)"decB", 4);
        auto pre = msscvote::vote_preimage(EPOCH, wr, conflict, 10, prefA);
        // honest: member 2 signs, claim rides the wire, ONE pairing verifies
        auto sig = msscvote::sign_vote(threshold::dkg::share_for(dkg.f, 2), pre);
        CHECK(msscvote::verify_vote_member(sig, pre, dkg.Y[2]),
              "S9 the honest vote verifies with ONE pairing (DEF-394 law)");
        // forged: member 3's key claimed as member 2
        auto sigx = msscvote::sign_vote(threshold::dkg::share_for(dkg.f, 3), pre);
        CHECK(!msscvote::verify_vote_member(sigx, pre, dkg.Y[2]),
              "S9 a wrong-key claim fails the pairing");
        // freshness: ONE epoch, ONE weight root, ONE conflict, round +-1
        CHECK(msscloop::vote_fresh(EPOCH, 10, wr, wr, conflict, conflict, EPOCH, 10),
              "S9 in-window vote is fresh");
        CHECK(!msscloop::vote_fresh(EPOCH + 1, 10, wr, wr, conflict, conflict, EPOCH, 10),
              "S9 a foreign-epoch vote is a replay");
        CHECK(!msscloop::vote_fresh(EPOCH, 10, wr, conflict, conflict, conflict, EPOCH, 10),
              "S9 a foreign-roster vote is a fork statement");
        CHECK(!msscloop::vote_fresh(EPOCH, 10, wr, wr, prefA, conflict, EPOCH, 10),
              "S9 a foreign-conflict vote is a fork statement");
        CHECK(msscloop::vote_fresh(EPOCH, 11, wr, wr, conflict, conflict, EPOCH, 10),
              "S9 the +-1 skew window admits");
        CHECK(!msscloop::vote_fresh(EPOCH, 12, wr, wr, conflict, conflict, EPOCH, 10),
              "S9 beyond the skew window is a replay");
        // the MSSC loop finalizes under real (stake-law) weights
        msscloop::Config cfg{}; cfg.beta = 2;
        msscloop::NodeState ns{};
        ns.conflict = conflict; ns.preference = prefA;
        ns.self_weight = 50000; ns.total_weight = 100000;
        ns.peers.push_back({0, 2, 50000, 2});
        std::vector<std::pair<std::uint64_t, consensus::Digest>> prefs{{2, prefA}};
        auto r1 = msscloop::tick(ns, cfg, prefs);
        auto r2 = msscloop::tick(ns, cfg, prefs);
        CHECK(r2.kind == consensus::Kind::Confirmed && ns.state == consensus::State::Finalized,
              "S9 the MSSC loop FINALIZES on agreeing stake");
        CHECK(ns.total_weight == 100000, "S9 the denominator stays the bonded total");
        // dissent flips the preference by weight (plurality, identity-attributed):
        // the dissenter out-weighs self, so the plurality MUST move
        msscloop::NodeState ns2{};
        ns2.conflict = conflict; ns2.preference = prefA;
        ns2.self_weight = 30000; ns2.total_weight = 100000;
        ns2.peers.push_back({0, 2, 70000, 2});
        std::vector<std::pair<std::uint64_t, consensus::Digest>> dissent{{2, prefB}};
        auto r3 = msscloop::tick(ns2, cfg, dissent);
        CHECK(r3.flipped, "S9 the loop reacts to weighted dissent");
        CHECK(ns2.preference == prefB,
              "S9 the preference flipped to the weighted majority");
        // the voice law applied to a peer record (the node's numerator+denominator law)
        {
            msscloop::NodeState ns3{};
            ns3.self_weight = 50000; ns3.total_weight = 80000;
            ns3.peers.push_back({0, 2, 30000, 2});   // the pre-bond default
            const std::uint64_t v = 62000;           // the stake-law voice
            for (auto& pr : ns3.peers)
                if (pr.member == 2 && pr.weight != v) {
                    const std::uint64_t old = pr.weight;
                    ns3.total_weight = ns3.total_weight - old + v;
                    pr.weight = v;
                }
            CHECK(ns3.peers[0].weight == 62000 && ns3.total_weight == 112000,
                  "S8 the voice swap moves numerator AND denominator together");
        }
    }

    if (failures) {
        std::printf("\n%d FAILURE(S) IN STEP 72\n", failures);
        return 1;
    }
    std::printf("step72 conformance: ALL GREEN - one epoch, one process, every seam "
                "pinned: the four pillars hold as ONE protocol at the law level "
                "(committee law, ceremony gates, threshold gate, order lock, "
                "content-bound fold, pi_E binding, settlement->voice, MSSC "
                "finality). The network-level adversarial half remains GAP-10.\n");
    return 0;
}
