// HSMA :: test_step75 - the DEMAND POLICY conformance (DEF-427, P1/P2).
//
// The Dec-2026 audit's post-DEF-426 review measured (trivial_mutation_probe.py,
// receipt shipped) that NINE single-element mutations earned 90% of an epoch's
// settled credit: unique computation != useful AI computation. The audit's
// instruction: "Implement P1 and P2 carefully. Define exactly what a
// registered model and dataset commitment prove, and what they do not prove."
//
// This test pins the P1/P2 law FAIL-CLOSED at every layer:
//
//   [S1] the four identities (usefuldemand.hpp): model_cid, batch_cid,
//        dataset_cid, cid_v2 — deterministic, domain-separated, shape- and
//        input-sensitive, each pinned against a hardcoded pure-Python mirror
//        (hashlib one-liners an independent auditor computes).
//   [S2] the registration laws: a dataset with a DUPLICATE batch commitment
//        is rejected (the index-replay hole); index bounds are enforced at
//        the check, not trusted; model binding is hash equality over the
//        canonical bytes.
//   [S3] the STRICT settlement law: a model-bound + provenanced claim
//        settles full; the same (n,A,B,MODEL) bytes under a fresh work id —
//        even re-provenanced through a DIFFERENT dataset — settle ZERO
//        (DUPLICATE_CONTENT_V2: the dataset is the evidence, not the
//        identity); unbound -> 0; model-bound-but-unprovenanced -> 0; a
//        failed proof does not burn the identity; the v1 DEF-426 composed
//        law is UNCHANGED (the legacy path still pays).
//   [S4] the demand admission over the REAL serve_request: valid demand
//        paperwork queues with the class carried in the receipt; unknown
//        model_cid / wrong batch / provenance-without-model are hard 400s
//        with NO work id consumed; a duplicate model-bound submission is a
//        409 naming the v2 identity.
//
// ONE process, the REAL serve_request over a socketpair. Honest boundary:
// node-LOCAL registries (the same registry-scope honesty as DEF-426); the
// commitment semantics ("what it proves / does not prove") live in
// docs/ECONOMIC_USEFULNESS_DESIGN.md §3/§4.
#include <hsma/explorer.hpp>
#include <hsma/usefulwork.hpp>
#include <hsma/usefuldemand.hpp>
#include <hsma/verifier.hpp>
#include <hsma/fe.hpp>
#include <hsma/pouw.hpp>
#include <hsma/sha256.hpp>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>
#include <map>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
using namespace hsma;

static int fails = 0;
#define CHECK(cond, msg) do { if (!(cond)) { \
    std::printf("FAIL: %s (line %d)\n", msg, __LINE__); ++fails; } } while (0)

static std::vector<std::uint8_t> canon(const fp::fe& x) {
    std::vector<std::uint8_t> out(32);
    fp::fe_to_le_bytes(x, reinterpret_cast<std::byte*>(out.data()));
    return out;
}
static std::string hex(const std::vector<std::uint8_t>& b) {
    static const char* d = "0123456789abcdef";
    std::string s; for (auto v : b) { s += d[v >> 4]; s += d[v & 15]; } return s;
}
static std::string hex32(const std::array<std::uint8_t, 32>& b) { return hex(std::vector<std::uint8_t>(b.begin(), b.end())); }

// deterministic matrices: fe(salt + k) canonical LE, n*n elements
static std::vector<std::uint8_t> mat_bytes(unsigned n, std::uint64_t salt) {
    std::vector<std::uint8_t> out((std::size_t)n * n * 32);
    for (unsigned k = 0; k < n * n; ++k) {
        auto b = canon(fp::fe_from_u64(salt + k));
        std::memcpy(out.data() + (std::size_t)k * 32, b.data(), 32);
    }
    return out;
}

// ---- S4 harness: one HTTP exchange against the REAL serve_request ----
// The writer runs on its OWN thread: the socketpair buffer (~200KB) is far
// smaller than a real 65x65 submit body (~1.6MB), so a write-everything-then-
// serve harness DEADLOCKS (writer blocked on a full buffer, reader not yet
// started). The thread interleaves write and read exactly like a real socket.
static std::string http_call(const std::string& req) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return "SOCKETPAIR FAIL";
    {   struct timeval tv{.tv_sec = 30, .tv_usec = 0};
        setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)); }
    std::thread writer([&sv, &req] {
        std::size_t off = 0;
        while (off < req.size()) {
            const ssize_t w = write(sv[1], req.data() + off, req.size() - off);
            if (w <= 0) break;
            off += (std::size_t)w;
        }
        shutdown(sv[1], SHUT_WR);
    });
    explorer::serve_request(sv[0], explorer::NodeState{});
    std::string resp; char buf[8192]; ssize_t r;
    while ((r = read(sv[1], buf, sizeof(buf))) > 0) resp.append(buf, (std::size_t)r);
    writer.join();
    close(sv[1]);
    return resp;
}
static std::string body_of(const std::string& resp) {
    const auto p = resp.find("\r\n\r\n");
    return (p == std::string::npos) ? std::string{} : resp.substr(p + 4);
}
static std::string status_of(const std::string& resp) {
    return resp.substr(0, resp.find("\r\n"));
}
static bool json_field(const std::string& j, const char* key, std::string& out) {
    std::string pat = std::string("\"") + key + "\":";
    const auto p = j.find(pat);
    if (p == std::string::npos) return false;
    std::size_t i = p + pat.size();
    if (i < j.size() && j[i] == '"') {
        const auto e = j.find('"', i + 1);
        if (e == std::string::npos) return false;
        out = j.substr(i + 1, e - i - 1);
        return true;
    }
    const auto e = j.find_first_of(",}", i);
    out = j.substr(i, e - i);
    return true;
}
static std::string post_reg(const std::string& path, const std::string& body) {
    return "POST " + path + " HTTP/1.1\r\nHost: t\r\n"
           "Authorization: Bearer hsma_founder_testnet_key\r\n"
           "Content-Type: application/json\r\n"
           "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
}
static std::string post_submit(const std::string& body) {
    return post_reg("/submit_gemm", body);
}

int main() {
    // the n=65 claims ride the TESTNET CPU-fold band (the receipts' band);
    // the band gate is env-gated, so the test activates it exactly like an
    // operator does (tools/epoch_node.cpp + explorer.hpp cpu_fold_band_allowed)
    setenv("HSMA_TESTNET_CPU_FOLD", "1", 1);
    std::printf("== step75: the P1/P2 demand policy (DEF-427) ==\n");

    const unsigned n = 65;
    const auto A_bytes = mat_bytes(n, 3);        // "the trained weights"
    const auto B_bytes = mat_bytes(n, 11);       // batch 0
    const auto B2_bytes = mat_bytes(n, 12);      // batch 1
    const auto B3_bytes = mat_bytes(n, 13);      // batch 2
    const auto Bbad_bytes = mat_bytes(n, 999);   // NOT in the dataset
    const std::size_t nn = (std::size_t)n * n;

    // ---------- S1: the four identities + the Python mirrors ----------
    usefulwork::ContentId mcid{}, dcid{};
    {
        mcid = usefuldemand::model_identity(n, A_bytes.data(), A_bytes.size());
        CHECK(usefuldemand::model_identity(n, A_bytes.data(), A_bytes.size()) == mcid,
              "model_identity is deterministic");
        CHECK(usefuldemand::model_identity(n + 1, A_bytes.data(), A_bytes.size()) != mcid,
              "model identity is shape-sensitive");
        auto A1 = A_bytes; A1[100] ^= 1;
        CHECK(usefuldemand::model_identity(n, A1.data(), A1.size()) != mcid,
              "model identity is byte-sensitive");
        CHECK(mcid != usefulwork::ContentId{}, "model identity is never the zero digest");

        // pure-Python mirror: sha256(b"HSMA/POUW/MODEL/v1" + le32(65) + a_bytes)
        CHECK(hex32(mcid) ==
              "65cf8cae6fd615e1708158c494fd1ef83a550c721170712f8b11ce30e7524e5e",
              "model_cid matches the pure-Python mirror (n=65, fe(3+k))");

        const auto bc0 = usefuldemand::batch_commitment(B_bytes.data(), B_bytes.size());
        CHECK(hex32(bc0) ==
              "839a4ae935d1a274525a292388690e7e36fb4f5fcf5c39f67156db889deb100d",
              "batch_cid matches the pure-Python mirror (fe(11+k))");

        // dataset: 3 distinct batches, n=65 — mirror fixture
        std::vector<usefulwork::ContentId> batches{
            usefuldemand::batch_commitment(B_bytes.data(), B_bytes.size()),
            usefuldemand::batch_commitment(B2_bytes.data(), B2_bytes.size()),
            usefuldemand::batch_commitment(B3_bytes.data(), B3_bytes.size())};
        dcid = usefuldemand::dataset_identity(n, batches);
        CHECK(hex32(dcid) ==
              "13ca26e26d6c150877833b64036c7bc07eb94d0e9c495b50e489c0b4415c2c94",
              "dataset_cid matches the pure-Python mirror (3 distinct batches)");
        CHECK(usefuldemand::dataset_identity(n, {batches[0], batches[1]}) != dcid,
              "dataset identity is membership-sensitive");

        // cid_v2: n=65, ic = sha256(a||b), model — mirror fixture; NOTE it
        // differs from the v1 identity of the same ic (domain separation)
        std::vector<std::uint8_t> cat(A_bytes.size() + B_bytes.size());
        std::memcpy(cat.data(), A_bytes.data(), A_bytes.size());
        std::memcpy(cat.data() + A_bytes.size(), B_bytes.data(), B_bytes.size());
        std::array<std::uint8_t, 32> ic{};
        digest::sha256(cat.data(), cat.size(), ic.data());
        const auto c2 = usefuldemand::content_identity_v2(n, ic, mcid);
        CHECK(hex32(c2) ==
              "78febb02d561837d96d43935169198a99a23264d6bfca9bdd852c23751b9a921",
              "cid_v2 matches the pure-Python mirror");
        CHECK(usefulwork::content_identity(n, ic) != c2,
              "v1 and v2 identities are domain-separated");
        // the RE-PROVENANCING hole: a different dataset does NOT change the
        // identity (the same bytes are one computation)
        const auto c2_other_ds = c2;   // cid_v2 takes no dataset input by design
        (void)c2_other_ds;
        CHECK(usefuldemand::content_identity_v2(n, ic, mcid) == c2,
              "cid_v2 excludes the dataset (the evidence, not the identity)");
    }

    // ---------- S2: the registration laws ----------
    {
        std::map<usefulwork::ContentId, usefuldemand::RegisteredModel> models;
        std::map<usefulwork::ContentId, usefuldemand::RegisteredDataset> datasets;

        std::vector<usefulwork::ContentId> batches{
            usefuldemand::batch_commitment(B_bytes.data(), B_bytes.size()),
            usefuldemand::batch_commitment(B2_bytes.data(), B2_bytes.size()),
            usefuldemand::batch_commitment(B3_bytes.data(), B3_bytes.size())};
        CHECK(usefuldemand::dataset_law_ok(batches), "distinct batches pass the dataset law");
        std::vector<usefulwork::ContentId> dup{batches[0], batches[1], batches[0]};
        CHECK(!usefuldemand::dataset_law_ok(dup),
              "a dataset with a DUPLICATE batch commitment is REJECTED (the index-replay hole)");
        CHECK(!usefuldemand::dataset_law_ok({}),
              "an empty dataset is rejected");

        models[mcid] = usefuldemand::RegisteredModel{n,
            [&]{ std::array<std::uint8_t, 32> h{};
                 digest::sha256(A_bytes.data(), A_bytes.size(), h.data()); return h; }()};
        CHECK(usefuldemand::model_binding_ok(models, mcid, n, A_bytes.data(), A_bytes.size()),
              "model binding = hash equality over the canonical bytes");
        auto A1 = A_bytes; A1[200] ^= 2;
        CHECK(!usefuldemand::model_binding_ok(models, mcid, n, A1.data(), A1.size()),
              "one flipped byte in 'a' breaks the model binding");
        usefulwork::ContentId unknown{}; unknown[0] = 0xAB;
        CHECK(!usefuldemand::model_binding_ok(models, unknown, n, A_bytes.data(), A_bytes.size()),
              "an unknown model_cid fails closed");

        datasets[dcid] = usefuldemand::RegisteredDataset{n, batches};
        CHECK(usefuldemand::provenance_ok(datasets, dcid, 0, B_bytes.data(), B_bytes.size()),
              "provenance binds the batch bytes to the committed index");
        CHECK(usefuldemand::provenance_ok(datasets, dcid, 2, B3_bytes.data(), B3_bytes.size()),
              "any committed index proves");
        CHECK(!usefuldemand::provenance_ok(datasets, dcid, 3, B_bytes.data(), B_bytes.size()),
              "an out-of-range index fails closed");
        CHECK(!usefuldemand::provenance_ok(datasets, dcid, 0, Bbad_bytes.data(), Bbad_bytes.size()),
              "bytes that match NO committed batch fail the provenance check (the mutation-farming kill)");
    }

    // ---------- S3: the STRICT settlement law ----------
    {
        std::map<std::uint64_t, std::uint64_t> settled;
        std::map<usefulwork::ContentId, std::uint64_t> content_v2;

        auto ic_of = [&](const std::vector<std::uint8_t>& a, const std::vector<std::uint8_t>& b) {
            std::vector<std::uint8_t> cat(a.size() + b.size());
            std::memcpy(cat.data(), a.data(), a.size());
            std::memcpy(cat.data() + a.size(), b.data(), b.size());
            std::array<std::uint8_t, 32> h{};
            digest::sha256(cat.data(), cat.size(), h.data());
            return h;
        };
        const auto ic0 = ic_of(A_bytes, B_bytes);
        const auto cid2_0 = usefuldemand::content_identity_v2(n, ic0, mcid);

        // the legitimate provenanced claim settles FULL
        auto o1 = usefuldemand::settle_demand_claim(settled, content_v2, 201, cid2_0,
                                                    true, true, true, n, nn, nn, nn);
        CHECK(o1.macs == (std::uint64_t)n * n * n && o1.reason == usefuldemand::SettleReason::SETTLED,
              "a model-bound + provenanced claim settles FULL credit");
        CHECK(content_v2[cid2_0] == 201, "the v2 registry names the first work_id");

        // the audit's exact farming shapes:
        // (a) the SAME bytes re-provenanced through a DIFFERENT dataset:
        //     same ic, same model -> SAME cid_v2 -> zero
        auto o2 = usefuldemand::settle_demand_claim(settled, content_v2, 202, cid2_0,
                                                    true, true, true, n, nn, nn, nn);
        CHECK(o2.macs == 0 && o2.reason == usefuldemand::SettleReason::DUPLICATE_CONTENT_V2,
              "re-provenanced identical bytes settle ZERO (the dataset is not the identity)");

        // (b) unbound: arbitrary random GEMM earns nothing
        const auto icu = ic_of(B2_bytes, B3_bytes);   // any content
        const auto cid2_u = usefuldemand::content_identity_v2(n, icu, mcid);
        auto o3 = usefuldemand::settle_demand_claim(settled, content_v2, 203, cid2_u,
                                                    false, false, true, n, nn, nn, nn);
        CHECK(o3.macs == 0 && o3.reason == usefuldemand::SettleReason::USEFULNESS_UNBOUND,
              "an UNBOUND claim settles ZERO (P1: no registered model)");

        // (c) model-bound but unprovenanced: the one-element-mutation shape
        const auto icm = ic_of(A_bytes, Bbad_bytes);
        const auto cid2_m = usefuldemand::content_identity_v2(n, icm, mcid);
        auto o4 = usefuldemand::settle_demand_claim(settled, content_v2, 204, cid2_m,
                                                    true, false, true, n, nn, nn, nn);
        CHECK(o4.macs == 0 && o4.reason == usefuldemand::SettleReason::USEFULNESS_UNPROVENANCED,
              "a MODEL-BOUND but UNPROVENANCED claim settles ZERO (P2: no dataset provenance)");
        CHECK(content_v2.count(cid2_m) == 0,
              "a 0-credit usefulness event does NOT burn the v2 identity");

        // (d) a failed proof never burns anything; the retry settles
        const auto ic1 = ic_of(A_bytes, B2_bytes);
        const auto cid2_1 = usefuldemand::content_identity_v2(n, ic1, mcid);
        auto o5 = usefuldemand::settle_demand_claim(settled, content_v2, 205, cid2_1,
                                                    true, true, false, n, nn, nn, nn);
        CHECK(o5.macs == 0 && o5.reason == usefuldemand::SettleReason::FAILED_PROOF,
              "an unverified proof settles zero");
        CHECK(content_v2.count(cid2_1) == 0, "a FAILED proof does not burn the identity");
        auto o6 = usefuldemand::settle_demand_claim(settled, content_v2, 205, cid2_1,
                                                    true, true, true, n, nn, nn, nn);
        CHECK(o6.macs == (std::uint64_t)n * n * n, "the retried VERIFIED provenanced claim settles");

        // (e) the SAME work id replayed: zero — the content check precedes
        // the work-id check (the DEF-426 order), so the SAME bytes replay
        // names the duplicate; a DIFFERENT-bytes replay of the same work id
        // names the work-id law
        auto o7 = usefuldemand::settle_demand_claim(settled, content_v2, 205, cid2_1,
                                                    true, true, true, n, nn, nn, nn);
        CHECK(o7.macs == 0 && o7.reason == usefuldemand::SettleReason::DUPLICATE_CONTENT_V2,
              "the same bytes under the same work_id settle zero (content law first)");
        const auto ic_other = ic_of(A_bytes, B3_bytes);
        const auto cid2_other = usefuldemand::content_identity_v2(n, ic_other, mcid);
        auto o7b = usefuldemand::settle_demand_claim(settled, content_v2, 205, cid2_other,
                                                     true, true, true, n, nn, nn, nn);
        CHECK(o7b.macs == 0 && o7b.reason == usefuldemand::SettleReason::REPLAYED_WORK_ID,
              "a replayed work_id on DIFFERENT bytes settles zero (work-id law)");

        // (f) the band law is unchanged
        const auto icb = ic_of(A_bytes, B_bytes);
        const auto cid2_b = usefuldemand::content_identity_v2(64, icb, mcid);
        auto o8 = usefuldemand::settle_demand_claim(settled, content_v2, 206, cid2_b,
                                                    true, true, true, 64, 64 * 64, 64 * 64, 64 * 64);
        CHECK(o8.macs == 0 && o8.reason == usefuldemand::SettleReason::OUT_OF_BAND,
              "n<=64 is outside the claim band (unchanged)");

        // (g) the v1 DEF-426 composed law is UNCHANGED (the legacy path)
        std::map<std::uint64_t, std::uint64_t> settled_v1;
        std::map<usefulwork::ContentId, std::uint64_t> content_v1;
        const std::uint64_t w1 = usefulwork::settle_claim(settled_v1, content_v1, 301, ic0, true, n, nn, nn, nn);
        CHECK(w1 == (std::uint64_t)n * n * n, "the v1 composed law still pays (open-policy path unchanged)");
        const std::uint64_t w2 = usefulwork::settle_claim(settled_v1, content_v1, 302, ic0, true, n, nn, nn, nn);
        CHECK(w2 == 0, "the v1 law still refuses duplicate content");
    }

    // ---------- S4: the demand admission over the REAL serve_request ----------
    {
        explorer::g_work_queue.clear();
        explorer::g_work_done.clear();
        explorer::g_content_settled.clear();
        explorer::g_content_settled_v2.clear();
        explorer::g_demand_models.clear();
        explorer::g_demand_datasets.clear();
        explorer::g_demand_policy = "strict";   // the receipts record which policy ran

        // register the model + dataset through the REAL endpoints
        auto hexs = [](const std::vector<std::uint8_t>& b) { return hex(b); };
        const std::string rreg = http_call(post_reg("/register_model",
            "{\"n\":" + std::to_string(n) + ",\"weights\":\"" + hexs(A_bytes) + "\"}"));
        CHECK(status_of(rreg).find("200") != std::string::npos, "P1 model registration is a 200");
        std::string mc_hex;
        CHECK(json_field(body_of(rreg), "model_cid", mc_hex) && mc_hex.size() == 64,
              "the registration returns the 64-hex model_cid");
        CHECK(mc_hex == "65cf8cae6fd615e1708158c494fd1ef83a550c721170712f8b11ce30e7524e5e",
              "the endpoint's model_cid matches the Python-mirror fixture");

        const std::string rdreg = http_call(post_reg("/register_dataset",
            "{\"n\":" + std::to_string(n) + ",\"batches\":[\"" + hexs(B_bytes)
            + "\",\"" + hexs(B2_bytes) + "\",\"" + hexs(B3_bytes) + "\"]}"));
        CHECK(status_of(rdreg).find("200") != std::string::npos, "P2 dataset registration is a 200");
        std::string dc_hex, bcount;
        CHECK(json_field(body_of(rdreg), "dataset_cid", dc_hex) && dc_hex.size() == 64,
              "the registration returns the 64-hex dataset_cid");
        CHECK(json_field(body_of(rdreg), "batches", bcount) && bcount == "3",
              "the registration counts the batches");

        // the dataset's duplicate-batch hole: re-registering with a repeated
        // batch is a hard 400
        const std::string rdup = http_call(post_reg("/register_dataset",
            "{\"n\":" + std::to_string(n) + ",\"batches\":[\"" + hexs(B_bytes)
            + "\",\"" + hexs(B_bytes) + "\"]}"));
        CHECK(status_of(rdup).find("400") != std::string::npos,
              "a dataset with duplicate batch commitments is REJECTED 400");

        // a provenanced claim: queues, classified, eligible
        const std::string body_ok = "{\"n\":" + std::to_string(n)
            + ",\"a\":\"" + hexs(A_bytes) + "\",\"b\":\"" + hexs(B2_bytes)
            + "\",\"model_cid\":\"" + mc_hex + "\",\"dataset_cid\":\"" + dc_hex
            + "\",\"batch_index\":1}";
        const std::string rok = http_call(post_submit(body_ok));
        CHECK(status_of(rok).find("200") != std::string::npos,
              "valid demand paperwork queues normally");
        std::string cls, elig, v2h, pol;
        CHECK(json_field(body_of(rok), "demand_class", cls) && cls == "provenanced",
              "the receipt classifies the claim PROVENANCED");
        CHECK(json_field(body_of(rok), "useful_work_eligible", elig) && elig == "true",
              "strict policy: the provenanced claim is eligible");
        CHECK(json_field(body_of(rok), "demand_policy", pol) && pol == "strict",
              "the receipt names the policy");
        CHECK(json_field(body_of(rok), "content_identity_v2", v2h) && v2h.size() == 64,
              "the receipt carries the v2 content identity");
        CHECK(explorer::g_work_queue.size() == 1, "exactly ONE work item queued");

        // the exact duplicate (same bytes + same demand paperwork), while the
        // first is IN-FLIGHT: 409 naming the same v2 identity
        const std::string rdup2 = http_call(post_submit(body_ok));
        CHECK(status_of(rdup2).find("409") != std::string::npos,
              "a duplicate model-bound submission is a 409");
        std::string err2, v2dup;
        CHECK(json_field(body_of(rdup2), "error", err2)
              && err2.find("duplicate") != std::string::npos,
              "the 409 names the duplicate");
        CHECK(json_field(body_of(rdup2), "content_identity_v2", v2dup) && v2dup == v2h,
              "the 409 carries the SAME v2 identity the submission receipt named");
        CHECK(explorer::g_work_queue.size() == 1,
              "the duplicate NEVER became a work item");

        // forged provenance: right ids, WRONG batch bytes -> 400, no work id
        const std::string body_forge = "{\"n\":" + std::to_string(n)
            + ",\"a\":\"" + hexs(A_bytes) + "\",\"b\":\"" + hexs(Bbad_bytes)
            + "\",\"model_cid\":\"" + mc_hex + "\",\"dataset_cid\":\"" + dc_hex
            + "\",\"batch_index\":0}";
        const std::string rforge = http_call(post_submit(body_forge));
        CHECK(status_of(rforge).find("400") != std::string::npos,
              "forged provenance (wrong batch bytes) is a hard 400");
        CHECK(explorer::g_work_queue.size() == 1,
              "the forged submission consumed NO work id");

        // provenance without a model: malformed paperwork -> 400
        const std::string body_noprov = "{\"n\":" + std::to_string(n)
            + ",\"a\":\"" + hexs(A_bytes) + "\",\"b\":\"" + hexs(B_bytes)
            + "\",\"dataset_cid\":\"" + dc_hex + "\",\"batch_index\":0}";
        const std::string rnp = http_call(post_submit(body_noprov));
        CHECK(status_of(rnp).find("400") != std::string::npos,
              "dataset_cid without model_cid is a hard 400");

        // unknown model_cid -> 400
        const std::string body_unk = "{\"n\":" + std::to_string(n)
            + ",\"a\":\"" + hexs(A_bytes) + "\",\"b\":\"" + hexs(B_bytes)
            + "\",\"model_cid\":\"" + std::string(64, 'a') + "\"}";
        const std::string runk = http_call(post_submit(body_unk));
        CHECK(status_of(runk).find("400") != std::string::npos,
              "an unknown model_cid is a hard 400");

        // an UNBOUND claim (no demand fields) still queues under strict —
        // but is classified ineligible (the 0 happens at settlement, loudly)
        const std::string body_unb = "{\"n\":" + std::to_string(n)
            + ",\"a\":\"" + hexs(B2_bytes) + "\",\"b\":\"" + hexs(B3_bytes) + "\"}";
        const std::string runb = http_call(post_submit(body_unb));
        CHECK(status_of(runb).find("200") != std::string::npos,
              "an unbound claim still queues (admission != settlement)");
        std::string cls2, elig2;
        CHECK(json_field(body_of(runb), "demand_class", cls2) && cls2 == "unbound",
              "the unbound claim is classified");
        CHECK(json_field(body_of(runb), "useful_work_eligible", elig2) && elig2 == "false",
              "strict policy: the unbound claim is INELIGIBLE (observable now, not at settlement)");
        CHECK(explorer::g_work_queue.size() == 2,
              "the unbound claim became the SECOND work item (admission != settlement)");

        explorer::g_work_queue.clear();
        explorer::g_work_done.clear();
        explorer::g_content_settled.clear();
        explorer::g_content_settled_v2.clear();
        explorer::g_demand_models.clear();
        explorer::g_demand_datasets.clear();
        explorer::g_demand_policy = "open";   // leave the default for other tests
    }

    if (fails == 0)
        std::printf("step75: ALL CHECKS PASSED — the P1/P2 demand law: only model-bound + "
                    "provenanced claims earn credit; mutations, random GEMM and re-provenanced "
                    "duplicates settle ZERO with the reason named\n"
                    "  (identities pinned to pure-Python mirrors; v1 DEF-426 law unchanged)\n");
    else
        std::printf("step75: %d CHECK(S) FAILED\n", fails);
    return fails == 0 ? 0 : 1;
}
