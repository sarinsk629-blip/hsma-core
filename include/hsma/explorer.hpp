// HSMA :: explorer.hpp - P2-03 (GAP-07 testnet, DEC-243).
// A minimal HTTP server that serves the epoch node's state as JSON + HTML.
// Runs on a separate port from the P2P layer (default: 8080).
// No external dependencies — raw POSIX sockets, hand-built HTTP responses.
#pragma once
#include <hsma/p2p.hpp>
#include <hsma/pouw/model_commit.hpp>   // Phase 6.20 (DEC-s4): the REAL registry
#include <string>
#include <vector>
#include <cstdio>
#include <fcntl.h>
#include <cerrno>
#include <sys/stat.h>
#include <cstdint>
#include <ctime>
#include <cstring>
#include <cstdlib>
#include <fstream>
#include <map>
#include <mutex>
#include <atomic>
#include <chrono>
#include <algorithm>
#include <array>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#endif

// P6.1: PoUW + ModelCommit for the submission API routes
#include <hsma/pouw.hpp>
#include <hsma/sha256.hpp>
#include <hsma/usefulwork.hpp>   // DEF-426: the canonical content identity + settlement law
#include <hsma/usefuldemand.hpp> // DEF-427: the P1/P2 demand law (registered models + dataset provenance)
#include <hsma/usefulchain.hpp>  // P13 (DEF-428/429): the node-enforced chain + shape laws
#include <hsma/pouw/gemm_backend.hpp>
#include <hsma/pouw/model_commit.hpp>
// P6.1: the Pasta field parameters (for fp::fe operations in GEMM submission)
#include <pallas_params_gen.hpp>

namespace hsma::explorer {

// the epoch node's state (filled by the caller)
struct NodeState {
    std::uint64_t explorer_hb = 0;   // P5-D: explorer heartbeat
    unsigned epoch{};
    unsigned decree_count{};
    unsigned k_entries{};
    std::string state_root_hex;    // the current state root (hex)
    std::string pi_e_status;       // "ACCEPT" or "PENDING"
    unsigned pi_e_size{};
    unsigned total_rows{};
    unsigned total_vars{};
    std::size_t peer_count{};
    unsigned port{};
    std::string version{"0.1.0"};
    unsigned pouw_inner{};             // P2-06: the epoch GEMM inner dimension
    std::uint64_t pouw_weight{};       // verified MACs (0 if REJECT/PENDING)
    std::string pouw_verify;           // "ACCEPT" | "REJECT" | "PENDING"
    unsigned long long uptime_s = 0;   // P5-D: node age in seconds (node-written)
    unsigned long long hb_consensus = 0; // P5-D: consensus heartbeat counter (node-written)
    // Phase 6.17 v2 s2: the rotating epoch-verifier receipt (node-written).
    // has_receipt=false is the HONEST zero state: no pool has been audited yet.
    bool verifier_has_receipt = false;
    unsigned verifier_epoch{};          // epoch whose pool the last audit ran on
    std::size_t verifier_pool{};        // pool size at audit time
    std::uint64_t verifier_work_id{};   // the selected claim's work_id
    bool verifier_digest_ok{};          // tier-1: identity re-derivation
    bool verifier_recompute_ran{};      // tier-2 ran (fleet rung n<=64)
    bool verifier_recompute_ok{};       // tier-2 byte-exact
    bool verifier_pass{};               // overall verdict
    unsigned long long verifier_rotations = 0;  // lifetime deep-audit count
    std::string verifier_identity_hex;          // re-derived claim identity (64 hex)
    // ---- Phase 6.17 v2 s4: the DKG committee + the pool aggregate ----
    bool dkg_has = false;               // honest zero state until first deal
    unsigned dkg_epoch = 0;
    unsigned dkg_n = 0, dkg_t = 0;
    unsigned dkg_shares_ok = 0;
    std::string dkg_agg_pk_hex;         // aggregate pk C[0] (G2 affine, 384 hex)
    bool pool_has = false;              // the pool AGGREGATE receipt (s4)
    unsigned long long pool_size = 0;
    unsigned long long pool_structure_bad = 0, pool_unknown_work = 0;
    unsigned long long pool_tier1_ok = 0, pool_tier1_bad = 0;
    unsigned long long pool_tier2_ran = 0, pool_tier2_ok = 0, pool_tier2_bad = 0;
    unsigned long long pool_tier2_skipped = 0, pool_macs_spent = 0;
    unsigned long long pool_content_dupes = 0;   // DEF-426: duplicate-content claims in the pool
    bool pool_pass = false;
};

// ---- Phase 6.2: workload queue ----
enum class WorkStatus : std::uint8_t { QUEUED, PROCESSING, DONE, FAILED };
struct WorkItem {
    std::uint64_t id;
    std::uint64_t n;
    WorkStatus status;
    std::uint64_t submitted_at;
    std::uint64_t completed_at;
    bool verified;
    bool operator==(const WorkItem& o) const { return id == o.id; }
    // Phase 6.11: external data ingestion (opt-in via "a"/"b" hex fields)
    bool has_inputs = false;
    std::vector<fp::fe> A_in, B_in;   // n*n each, Montgomery domain
    std::uint64_t ingest_tag_a = 0, ingest_tag_b = 0; // transport tag (FNV-1a); ModelCommit binding = 6.11b
    // Phase 6.12: result-data delivery — C serialized canonical LE (32B/fe)
    bool has_result = false;
    std::vector<std::uint8_t> result_bytes;
    // Phase 6.11b: cryptographic input commitments (DEF-315: heap-typed)
    std::array<std::uint8_t, 32> ic{};   // SHA256(A_bytes || B_bytes) — set at ingestion
    // Phase 6.20 (DEC-s4): the model binding — 0 = unbound; nonzero = the
    // registered model this workload was ADMITTED against (the opening was
    // checked at submission; every receipt downstream carries the binding).
    std::uint64_t model_id = 0;
    bool commitment_checked = false;     // worker re-verified at pickup
    // DEF-427 (P1/P2 demand law): the declared demand paperwork. The
    // SUBMISSION admission checked these against the registries (fail-closed
    // 400s); the settlement site RE-DERIVES the class from the verifier-held
    // bytes and the registries — the paperwork is never trusted on its own.
    bool demand_declared = false;        // any demand field present
    usefulwork::ContentId demand_model_cid{};    // zero = not declared
    bool demand_model_side_b = false;           // P19 (DEF-439): the model rides field 'b' (the dataset then rides 'a')
    usefulwork::ContentId demand_dataset_cid{};  // zero = not declared
    std::uint64_t demand_batch_index = 0;
    usefuldemand::DemandClass demand_class = usefuldemand::DemandClass::UNBOUND;
    // P13 (DEF-428): the DECLARED chain edges. Admission checked them against
    // the verified-artifact commitment registry (fail-closed 400s); the
    // settlement site RE-DERIVES them from the verifier-held bytes — the
    // paperwork is never trusted on its own (the DEF-427 discipline).
    bool chain_a_declared = false;
    bool chain_b_declared = false;
    usefulwork::ContentId chain_a_parent{};   // zero = not declared
    usefulwork::ContentId chain_b_parent{};   // zero = not declared
    usefulchain::ChainOp chain_a_op = usefulchain::ChainOp::IDENTITY;
    usefulchain::ChainOp chain_b_op = usefulchain::ChainOp::IDENTITY;
    // P13 (DEF-429): the declared semantic row count (0 = the full shape law).
    bool rows_declared = false;
    unsigned rows_m = 0;
    // P14 (CA-R405): the EXTERNAL-PROOF path. A claim submitted with "c" +
    // "proof" carries the WORKER's result and its sum-check proof; a node in
    // --verify-mode external-proof verifies the proof (O(n^2) fold + the
    // sum-check identity) and NEVER performs the n^3 recompute — the
    // worker/verifier separation. Under the default recompute mode these
    // fields are a loud 400 (no silent modes, CA-R398).
    bool ext_proof = false;                 // "c" + "proof" were submitted
    std::vector<fp::fe> C_in;               // the worker's delivered result (n*n, Montgomery)
    std::vector<std::uint8_t> proof_blob;   // the serialized GemmProofV2 (proofserde v1)
};

// Phase 6.17 v2 s1.1 (CA-R345): the faucet write-back. A faucet-minted work
// used to prove over self-generated inputs that were never served — has_inputs
// stayed false, so the claim condition (has_inputs && verified) was
// structurally unsatisfiable and /claim_inputs 404'd for faucet work (the s1
// 404 root cause). This binds the generated matrices INTO the work record the
// way ingestion binds submitted data: A_in/B_in carry the exact bytes about to
// be proven, ic = SHA256(le(A)||le(B)) is bound at generation, and the
// worker's swap gate re-derives it — ONE uniform commitment invariant for
// both mint paths.
inline void bind_faucet_inputs(WorkItem& w,
                               const std::vector<fp::fe>& A,
                               const std::vector<fp::fe>& B) {
    w.A_in = A;
    w.B_in = B;
    w.has_inputs = true;
    const std::size_t m = w.A_in.size();
    std::vector<std::uint8_t> cat(m * 64);   // DEF-315: heap, sized by data
    for (std::size_t k = 0; k < m; ++k) {
        fp::fe_to_le_bytes(w.A_in[k], reinterpret_cast<std::byte*>(cat.data() + k * 32));
        fp::fe_to_le_bytes(w.B_in[k], reinterpret_cast<std::byte*>(cat.data() + m * 32 + k * 32));
    }
    digest::sha256(cat.data(), cat.size(), w.ic.data());
}

inline std::vector<WorkItem> g_work_queue;
inline std::map<std::uint64_t, WorkItem> g_work_done;
inline std::atomic<std::uint64_t> g_next_work_id{1};
inline std::mutex g_work_mutex;

// DEF-426: the canonical CONTENT registry — settled content identities only
// (cid -> the work_id that first settled it). Process-persistent BY DESIGN:
// it deliberately survives reset_epoch_ceremony() (that reset clears the
// per-epoch g_useful_settled — clearing this map too would reopen the
// cross-epoch duplicate-credit hole the Dec-2026 audit found). The submit
// gate below consults it to reject known-settled content at the door (409);
// the settlement site in epoch_node.cpp is the authoritative writer. Honest
// scope: node-local. Cross-NODE dedup is the pool audit's content_dupes
// report + the fleet upgrade path in docs/POUW_THREAT_MODEL.md.
inline std::map<usefulwork::ContentId, std::uint64_t> g_content_settled;

// DEF-426: the in-flight duplicate scan — identical (n, ic) already QUEUED
// (the window between submission and settlement). Caller holds g_work_mutex.
// Returns nullptr when no in-flight twin exists.
inline const WorkItem* inflight_duplicate(unsigned n, const std::array<std::uint8_t, 32>& ic) noexcept {
    for (const auto& w : g_work_queue)
        if (w.has_inputs && w.n == (std::uint64_t)n && w.ic == ic) return &w;
    return nullptr;
}

// ---- Phase 6.20 (DEC-s4): the REAL model registry ----
// THE OWNED DEFECT: /register_model used to fabricate a commitment from the
// model_id (deterministic dev weights), print, and forget — the P5-G Registry
// class existed, golden-proven, but NO state ever lived in it and NO workload
// was ever admitted against it. The registry is now REAL: registrations land
// in a live Registry instance, and /submit_gemm can bind a workload to a
// registered model through the OPENING check (weight_digest over the
// submitted bytes + r must recompute the registered commitment) — reject on
// mismatch, bind on match, and the binding rides the work record forever.
inline pouw::mcommit::Registry g_model_registry;
inline std::map<std::uint64_t, std::pair<pouw::mcommit::Digest32, std::uint64_t>> g_model_openings; // id -> (digest, r)
inline std::mutex g_model_mutex;

// DEF-427 (P1/P2 demand law): the content-addressed registries. Process-
// persistent BY DESIGN under the same discipline as g_content_settled —
// reset_epoch_ceremony() deliberately does NOT touch them (registered models
// and datasets are identity state, not epoch state). Honest scope: node-local
// (the same registry-scope honesty as DEF-426's content map).
inline std::map<usefulwork::ContentId, usefuldemand::RegisteredModel> g_demand_models;
inline std::map<usefulwork::ContentId, usefuldemand::RegisteredDataset> g_demand_datasets;
inline std::map<usefulwork::ContentId, std::uint64_t> g_content_settled_v2;  // cid_v2 -> first work_id
inline std::string g_demand_policy = "open";   // "open" (DEF-426 law unchanged) | "strict" (P1/P2: provenanced-only credit)
inline std::mutex g_demand_mutex;
// boot-lifetime demand counters (the /verifier receipt carries them; a 0-credit
// usefulness event is REPORTED, never silent — the DEF-426 discipline)
inline std::uint64_t g_demand_zero_unbound = 0;
inline std::uint64_t g_demand_zero_unprov = 0;
inline std::uint64_t g_demand_zero_dupv2 = 0;
inline std::uint64_t g_demand_zero_dupv1 = 0;     // P20 (DEF-444): the model-independent identity already settled
inline std::uint64_t g_demand_settled_prov = 0;

// P13 (DEF-428): the verified-artifact CHAIN commitment registry — the parent
// content identity -> the op commitments computed AT SETTLEMENT from the
// verifier-held recomputed C (the only authoritative result bytes). Process-
// persistent BY DESIGN under the g_content_settled discipline: the epoch
// ceremony must NOT touch it. Honest scope: node-local (restart window T2 /
// cross-node T3 unchanged until 5.1-5.4 — stated, not blurred).
inline std::map<usefulwork::ContentId, usefulchain::ChainCommit> g_chain_commits;
inline std::mutex g_chain_mutex;
inline std::uint64_t g_chain_zero_broken = 0;    // 0-credit CHAIN_BROKEN events (reported, never silent)
inline std::uint64_t g_chain_edges_settled = 0;  // claims settled WITH re-derived chain edges

// P14 (DEF-430): the registry BOUNDS law (review packet Q5 answered with
// implementation). g_chain_epochs stamps each parent with its settled epoch
// (the retention law reads it); the caps/quotas bound the memory surface the
// Q5 review named. Defaults preserve the P13 behavior EXCEPT the one thing
// Q5 flagged as unowned: an UNBOUNDED registry. The defaults bound the
// registry at 65536 parents (~13 MB of digests + map overhead) with a loud
// refusal at the boundary; --chain-cap 0 restores the unbounded P13 law
// explicitly. Everything is a LOUD boot flag (the CA-R398 discipline).
inline std::map<usefulwork::ContentId, std::uint64_t> g_chain_epochs;   // parent -> settled epoch
inline std::uint64_t g_chain_cap = 65536;            // --chain-cap (0 = unbounded, the P13 law)
inline std::uint64_t g_chain_quota_epoch = 4096;     // --chain-quota-epoch (0 = no per-epoch bound)
inline std::uint64_t g_chain_retention_epochs = 0;   // --chain-retention-epochs (0 = P13 no-expiry)
inline std::uint64_t g_chain_epoch = 0;              // the current settled-epoch stamp (ceremony-synced)
inline std::uint64_t g_chain_admitted_epoch = 0;     // this epoch's admissions (ceremony-reset)
inline std::uint64_t g_chain_refused_cap = 0;        // boot-lifetime: loud cap refusals
inline std::uint64_t g_chain_refused_quota = 0;      // boot-lifetime: loud quota refusals
inline std::uint64_t g_chain_expired_edges = 0;      // boot-lifetime: EXPIRED edge events
inline std::uint64_t g_chain_ineligible_skipped = 0; // 0-credit claims NOT committed (the eligibility law)

// P14 (CA-R405): the verification mode — "recompute" (default: the P13 law,
// the node recomputes C itself, proves and verifies) | "external-proof" (the
// WORKER computes C and submits it WITH its proof; the node verifies the
// proof — O(n^2) fold + the sum-check identity — and NEVER performs the n^3
// recompute; the worker/verifier separation). A loud boot flag; "c"/"proof"
// fields on a recompute node are a loud 400, and an external node refuses a
// claim without them (fail-closed, no silent modes).
inline std::string g_verify_mode = "recompute";
// ── P19 (DEF-440): the DURABLE REGISTRY JOURNAL + the CONTENT DECREE LAW ───
// T2 (restart double-credit) and T3 (cross-node double-credit) were MEASURED
// live at P18 (receipt_fleet_isolated: the same content credited twice across
// nodes and again after a process restart). Two opt-in laws close what a
// single honest node can close without touching the hash chain, the epoch
// header or the agreement gate (those remain the review-gated 5.1-5.4 path):
//
//   --registry-law journal|volatile (default volatile = the P18 law)
//     journal: every credit-settling content id, every chain commitment and
//     every remote mark is APPENDED to a hash-chained journal in the node's
//     data directory (fsync per record) and REPLAYED at boot, so a restarted
//     node refuses the content it already settled (HTTP 409) and still knows
//     its chain parents. Honest scope: durable against CRASHES; an operator
//     who deletes or rewrites the file can still re-credit — only the
//     consensus-committed history (5.1-5.4) protects against that.
//   --decree-law legacy|content (default legacy = the 43-byte claim decree)
//     content: the claim-decree payload carries the CONTENT ID behind the
//     folded digest (75 bytes; the fold still hashes the first 32 bytes, so
//     the hash chain and pi_E are unchanged). A node that folds a peer's
//     content decree marks that content settled-remotely and refuses it
//     locally (409). Honest scope: propagation is asynchronous — a claim
//     submitted before the peer's decree arrives still credits (the
//     simultaneous-settlement race is the 5.4 agreement-gate work); mixed
//     fleets (some nodes legacy) do NOT get the protection.
inline std::string g_registry_law = "volatile";      // --registry-law
inline std::string g_settle_law = "open";            // --settle-law open|elected (P22 DEF-460: the elected settler; review-gated)
inline std::size_t INGEST_CAP = 16u * 1024u * 1024u;   // --ingest-cap-mb (P23 DEF-464)
inline unsigned g_claim_n_max = 256;                   // --claim-n-max (P23 DEF-464): the work-API ceiling, stated once
inline std::string g_large_claim_dir;                  // --large-claim-dir (P23 DEF-465): raw-byte claim delivery
inline std::string g_decree_law = "legacy";          // --decree-law
inline std::string g_registry_journal_path;          // empty = no journal
inline std::FILE* g_registry_journal = nullptr;
inline std::array<std::uint8_t, 32> g_journal_chain{};   // running chain hash (advances ONLY after fsync)
inline std::uint64_t g_journal_records = 0;          // records replayed at boot (or since the last snapshot)
inline std::uint64_t g_journal_torn_tail = 0;        // incomplete tail records dropped at boot
inline std::uint64_t g_content_remote_marked = 0;    // content ids marked settled-elsewhere
inline std::mutex g_journal_mutex;
inline constexpr std::uint64_t CONTENT_REMOTE = ~0ull;   // the settled-elsewhere sentinel
// P20 (DEF-443): the journal is FAIL-CLOSED. Every append checks fwrite,
// fflush AND fsync; the running hash advances only after a confirmed sync; the
// first failure POISONS the journal (no further appends) and the settlement
// that needed the record is REFUSED credit (rolled back in memory), so a
// settled claim is never acknowledged without its durable record.
enum class JournalStatus : std::uint8_t { Ok = 0, NotOpen, WriteFailed, FlushFailed, SyncFailed, Poisoned };
inline bool g_journal_poisoned = false;
inline std::string g_journal_error;                    // the first failure, named
inline std::uint64_t g_journal_failed_appends = 0;
inline std::uint64_t g_journal_settle_refused = 0;     // settlements refused: no durable record
inline std::uint64_t g_journal_snapshots = 0;
inline std::uint64_t g_registry_snapshot_records = 100000;   // --registry-snapshot-records (0 = never)
inline std::uint64_t g_journal_bytes = 0;              // the live file's size (approximate: records x their size)
enum : std::uint8_t { JREC_CONTENT = 1, JREC_CHAIN = 2, JREC_REMOTE = 3, JREC_SETTLE = 4, JREC_SNAPSHOT = 5 };
// P20 (DEF-445): WHO marked a content settled-elsewhere, when, and on which
// decree — a mark that can refuse work is ATTRIBUTABLE and STAMPED.
struct RemoteMark { std::uint64_t member{}; std::uint64_t epoch{}; std::array<std::uint8_t, 32> claim_id{}; };
inline std::map<usefulwork::ContentId, RemoteMark> g_content_remote_attr;
inline std::uint64_t g_content_decrees_received = 0, g_content_decrees_bound = 0, g_content_decrees_unattributed = 0;
inline std::uint64_t g_content_decrees_dropped = 0, g_content_conflicts = 0, g_content_forwarded = 0, g_content_decrees_badsig = 0;
// P22 (DEF-459): every content the node settled itself that ANOTHER member also
// announced — the double-settlement record, keyed by content (not by decree bytes)
struct ConflictAttr { std::uint64_t member{}; std::uint64_t epoch{}; std::uint64_t foreign_work_id{}; };
inline std::uint64_t g_settle_not_elected = 0;   // DEF-460: settlements refused because the election named another member
inline std::map<usefulwork::ContentId, ConflictAttr> g_content_conflict_attr;
// P21 (DEF-450): the authenticated-decree (content-v2) refusal counters
inline std::uint64_t g_decree_v2_stale = 0, g_decree_v2_tip_mismatch = 0, g_decree_v2_accepted = 0, g_decree_v2_parent_tip = 0;

inline std::size_t explorer_detail_conflict_count() {
    std::lock_guard<std::mutex> lk(g_work_mutex);
    return g_content_conflict_attr.size();
}
inline const char* journal_status_name(JournalStatus st) {
    switch (st) {
        case JournalStatus::Ok: return "OK";
        case JournalStatus::NotOpen: return "NOT_OPEN";
        case JournalStatus::WriteFailed: return "WRITE_FAILED";
        case JournalStatus::FlushFailed: return "FLUSH_FAILED";
        case JournalStatus::SyncFailed: return "SYNC_FAILED";
        case JournalStatus::Poisoned: return "POISONED";
    }
    return "?";
}

// record = type(1) | len(2, LE) | payload(len) | chain(32)
// chain  = SHA256(prev_chain || type || len || payload)
//   JREC_CONTENT   cid_v1(32) | work_id(8)                         (P19 form, still replayed)
//   JREC_CHAIN     parent(32) | 13 digests(32 each) | epoch(8)     (P19 form, still replayed)
//   JREC_REMOTE    cid_v1(32) | member(8) | epoch(8) | claim_id(32)   (the P19 32-byte form still replays)
//   JREC_SETTLE    cid_v1(32) | cid_v2(32, zero when not demand-bound) | work_id(8) | flags(1) |
//                  [ 13 digests(32 each) | epoch(8) when flags&1 ]   — ONE record per settlement
//                  (the content identity AND the chain commitment are durable together or not at all)
//   JREC_SNAPSHOT  the whole registry state (see registry_journal_snapshot): the first record of
//                  a compacted journal; its chain hash continues from the tip it snapshotted
namespace registry_journal_detail {
inline void put16(std::vector<std::uint8_t>& v, std::uint16_t x) {
    v.push_back((std::uint8_t)x); v.push_back((std::uint8_t)(x >> 8));
}
inline void put64(std::vector<std::uint8_t>& v, std::uint64_t x) {
    for (int k = 0; k < 8; ++k) v.push_back((std::uint8_t)(x >> (8 * k)));
}
inline std::uint64_t get64(const std::uint8_t* p) {
    std::uint64_t x = 0; for (int k = 0; k < 8; ++k) x |= (std::uint64_t)p[k] << (8 * k); return x;
}
inline void put32(std::vector<std::uint8_t>& v, const std::array<std::uint8_t, 32>& b) {
    v.insert(v.end(), b.begin(), b.end());
}
inline std::array<std::uint8_t, 32> chain_of(const std::array<std::uint8_t, 32>& prev,
                                             std::uint8_t type, std::uint16_t len,
                                             const std::uint8_t* payload) {
    std::vector<std::uint8_t> cat;
    cat.reserve(32 + 3 + len);
    put32(cat, prev);
    cat.push_back(type);
    put16(cat, len);
    cat.insert(cat.end(), payload, payload + len);
    std::array<std::uint8_t, 32> out{};
    digest::sha256(cat.data(), cat.size(), out.data());
    return out;
}
inline usefulwork::ContentId read_cid(const std::uint8_t* p) {
    usefulwork::ContentId c{};
    for (int k = 0; k < 32; ++k) c[(std::size_t)k] = p[k];
    return c;
}
inline void put_chain_commit(std::vector<std::uint8_t>& pl, const usefulchain::ChainCommit& cc) {
    const usefulwork::ContentId* fields[13] = {
        &cc.identity, &cc.relu, &cc.transpose, &cc.softmax, &cc.layernorm,
        &cc.layernorm_sample, &cc.layernorm_sample_affine, &cc.gelu_tanh,
        &cc.rmsnorm_affine, &cc.rmsnorm_sample_affine, &cc.rope,
        &cc.rope_transpose, &cc.attn_softmax};
    for (int d = 0; d < 13; ++d) put32(pl, *fields[d]);
}
inline usefulchain::ChainCommit read_chain_commit(const std::uint8_t* p) {
    usefulchain::ChainCommit cc{};
    usefulwork::ContentId* fields[13] = {
        &cc.identity, &cc.relu, &cc.transpose, &cc.softmax, &cc.layernorm,
        &cc.layernorm_sample, &cc.layernorm_sample_affine, &cc.gelu_tanh,
        &cc.rmsnorm_affine, &cc.rmsnorm_sample_affine, &cc.rope,
        &cc.rope_transpose, &cc.attn_softmax};
    for (int d = 0; d < 13; ++d)
        for (int k = 0; k < 32; ++k) (*fields[d])[(std::size_t)k] = p[d * 32 + k];
    return cc;
}
// open for append, creating with 0600 (DEF-443: the journal is the node's own record)
inline std::FILE* open_append_private(const std::string& path, bool* created) {
    const int fd = ::open(path.c_str(), O_WRONLY | O_APPEND | O_CREAT, 0600);
    if (fd < 0) return nullptr;
    if (created) *created = true;
    (void)::fchmod(fd, 0600);   // an older world-readable journal is tightened on first open
    return ::fdopen(fd, "ab");
}
} // namespace registry_journal_detail

// Open (and replay) the journal. Returns false ONLY when a COMPLETE record
// fails the chain check (mid-file corruption or rewriting) or the file cannot
// be opened/created — the caller must refuse to boot. An incomplete tail
// record (a torn write) is dropped and the file truncated to the last
// complete record, loudly.
// P21 (DEF-452, snapshot audit F2): is this file a COMPLETE, hash-valid snapshot
// generation? A sidecar is only trusted if it parses as exactly one JREC_SNAPSHOT
// record whose chain hash (from the zero tip) matches. A torn .tmp beside a good
// .prev must never win the recovery.
inline bool journal_file_is_valid_snapshot(const std::string& path) {
    std::FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return false;
    std::vector<std::uint8_t> buf;
    {   std::uint8_t tmp[65536]; std::size_t r;
        while ((r = std::fread(tmp, 1, sizeof(tmp), f)) > 0) buf.insert(buf.end(), tmp, tmp + r); }
    std::fclose(f);
    if (buf.size() < 7 + 32) return false;
    if (buf[0] != JREC_SNAPSHOT || buf[1] != 0xFF || buf[2] != 0xFF) return false;
    const std::uint32_t len = (std::uint32_t)buf[3] | ((std::uint32_t)buf[4] << 8) |
                              ((std::uint32_t)buf[5] << 16) | ((std::uint32_t)buf[6] << 24);
    if (buf.size() != 7 + (std::size_t)len + 32) return false;      // exactly one record, nothing else
    std::vector<std::uint8_t> cat;
    registry_journal_detail::put32(cat, std::array<std::uint8_t, 32>{});
    cat.push_back(JREC_SNAPSHOT); cat.push_back(0xFF); cat.push_back(0xFF);
    for (int k = 0; k < 4; ++k) cat.push_back((std::uint8_t)(len >> (8 * k)));
    cat.insert(cat.end(), buf.begin() + 7, buf.begin() + 7 + (std::size_t)len);
    std::array<std::uint8_t, 32> h{}, stored{};
    digest::sha256(cat.data(), cat.size(), h.data());
    std::memcpy(stored.data(), buf.data() + 7 + len, 32);
    return h == stored;
}
inline bool registry_journal_open(std::string path, std::string* why = nullptr) {   // BY VALUE: the caller may pass the global itself
    std::lock_guard<std::mutex> lk(g_journal_mutex);
    if (g_registry_journal) { std::fclose(g_registry_journal); g_registry_journal = nullptr; }
    g_registry_journal_path.clear();
    g_journal_chain.fill(0);
    g_journal_records = 0;
    g_journal_torn_tail = 0;
    g_journal_poisoned = false;
    g_journal_error.clear();
    g_journal_bytes = 0;
    {   // only a REGULAR file can be a journal (a character device such as /dev/zero
        // would read as an endless stream of zero bytes)
        struct stat st{};
        if (::stat(path.c_str(), &st) == 0 && !S_ISREG(st.st_mode)) {
            if (why) *why = path + " is not a regular file — refusing (DEF-443)";
            return false;
        }
    }
    std::FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) {
        // P20 (DEF-444): a MISSING journal next to a sidecar is a crash inside a
        // compaction — recover, never start empty (an empty start would silently
        // forget every settlement). .tmp first (the newer state), then .prev.
        const std::string tmp = path + ".tmp", prev = path + ".prev";
        struct stat cst{};
        // the pending snapshot is trusted ONLY if it is a complete, hash-valid
        // generation; otherwise the previous generation is recovered instead
        // (snapshot audit F2: a torn .tmp used to win and boot with an empty registry)
        if (::stat(tmp.c_str(), &cst) == 0 && journal_file_is_valid_snapshot(tmp) && ::rename(tmp.c_str(), path.c_str()) == 0)
            std::fprintf(stderr, "[registry] journal was missing: recovered the pending snapshot (.tmp, verified)\n");
        else {
            if (::stat(tmp.c_str(), &cst) == 0) {
                ::rename(tmp.c_str(), (tmp + ".torn").c_str());
                std::fprintf(stderr, "[registry] a TORN pending snapshot (.tmp) was set aside as .tmp.torn\n");
            }
            if (::stat(prev.c_str(), &cst) == 0 && ::rename(prev.c_str(), path.c_str()) == 0)
                std::fprintf(stderr, "[registry] journal was missing: recovered the previous generation (.prev)\n");
        }
        f = std::fopen(path.c_str(), "rb");
    }
    if (!f) {   // no journal yet: start one (and KEEP the handle for appends)
        f = registry_journal_detail::open_append_private(path, nullptr);
        if (!f) { if (why) *why = "cannot create " + path + ": " + std::strerror(errno); return false; }
        g_registry_journal = f;
        g_registry_journal_path = path;
        return true;
    }
    std::vector<std::uint8_t> buf;
    {   std::uint8_t tmp[65536]; std::size_t r;
        while ((r = std::fread(tmp, 1, sizeof(tmp), f)) > 0) buf.insert(buf.end(), tmp, tmp + r); }
    std::fclose(f);
    std::size_t off = 0;
    const std::size_t total = buf.size();
    while (off < total) {
        if (off + 3 > total) { ++g_journal_torn_tail; break; }
        const std::uint8_t type = buf[off];
        if (type == 0) {   // a zero-filled tail (a preallocated or half-written block) is a torn tail
            bool zeros = true;
            for (std::size_t k = off; k < total; ++k) if (buf[k] != 0) { zeros = false; break; }
            if (zeros) { ++g_journal_torn_tail; break; }
        }
        std::uint32_t len = (std::uint16_t)(buf[off + 1] | (buf[off + 2] << 8));
        std::size_t hdr = 3;
        std::array<std::uint8_t, 32> expect{};
        bool extended = false;
        if (len == 0xFFFFu) {            // the EXTENDED record: len(4)
            if (off + 7 > total) { ++g_journal_torn_tail; break; }
            len = (std::uint32_t)buf[off + 3] | ((std::uint32_t)buf[off + 4] << 8) |
                  ((std::uint32_t)buf[off + 5] << 16) | ((std::uint32_t)buf[off + 6] << 24);
            hdr = 7;
            extended = true;
        }
        if (off + hdr + (std::size_t)len + 32 > total) { ++g_journal_torn_tail; break; }
        const std::uint8_t* payload = buf.data() + off + hdr;
        std::array<std::uint8_t, 32> stored{};
        std::memcpy(stored.data(), payload + len, 32);
        if (extended) {
            std::vector<std::uint8_t> cat;
            registry_journal_detail::put32(cat, std::array<std::uint8_t, 32>{});   // a snapshot is record 0 of a fresh file
            cat.push_back(type); cat.push_back(0xFF); cat.push_back(0xFF);
            for (int k = 0; k < 4; ++k) cat.push_back((std::uint8_t)(len >> (8 * k)));
            cat.insert(cat.end(), payload, payload + len);
            digest::sha256(cat.data(), cat.size(), expect.data());
        } else {
            expect = registry_journal_detail::chain_of(g_journal_chain, type, (std::uint16_t)len, payload);
        }
        if (expect != stored) {
            if (why) *why = "journal chain broken at record " + std::to_string(g_journal_records) +
                            " (mid-file corruption or rewriting — refusing to boot)";
            return false;
        }
        g_journal_chain = stored;
        bool ok = true;
        if (type == JREC_CONTENT && len == 40) {
            g_content_settled[registry_journal_detail::read_cid(payload)] = registry_journal_detail::get64(payload + 32);
        } else if (type == JREC_CHAIN && len == 32 + 13 * 32 + 8) {
            const auto parent = registry_journal_detail::read_cid(payload);
            g_chain_commits[parent] = registry_journal_detail::read_chain_commit(payload + 32);   // first-write-wins by replay order
            g_chain_epochs[parent] = registry_journal_detail::get64(payload + 32 + 13 * 32);
        } else if (type == JREC_REMOTE && (len == 32 || len == 80)) {
            const auto cid = registry_journal_detail::read_cid(payload);
            if (!g_content_settled.count(cid)) g_content_settled[cid] = CONTENT_REMOTE;
            if (len == 80) {
                RemoteMark m{};
                m.member = registry_journal_detail::get64(payload + 32);
                m.epoch = registry_journal_detail::get64(payload + 40);
                for (int k = 0; k < 32; ++k) m.claim_id[(std::size_t)k] = payload[48 + k];
                g_content_remote_attr[cid] = m;
            }
            ++g_content_remote_marked;
        } else if (type == JREC_SETTLE && len >= 32 + 32 + 8 + 1) {
            const auto v1 = registry_journal_detail::read_cid(payload);
            const auto v2 = registry_journal_detail::read_cid(payload + 32);
            const std::uint64_t wid = registry_journal_detail::get64(payload + 64);
            const std::uint8_t flags = payload[72];
            g_content_settled[v1] = wid;
            if (v2 != usefulwork::ContentId{}) g_content_settled_v2[v2] = wid;
            if ((flags & 1) && len == 32 + 32 + 8 + 1 + 13 * 32 + 8) {
                g_chain_commits[v1] = registry_journal_detail::read_chain_commit(payload + 73);
                g_chain_epochs[v1] = registry_journal_detail::get64(payload + 73 + 13 * 32);
            } else if (flags & 1) {
                ok = false;
            }
        } else if (type == JREC_SNAPSHOT) {
            // [prev_tip(32)] [n_content(8)] (cid(32) wid(8))*  [n_v2(8)] (cid(32) wid(8))*  [n_chain(8)] (parent(32) 13 digests epoch(8))* [next_work_id(8)]
            std::size_t q = 32;
            const std::uint64_t nc = registry_journal_detail::get64(payload + q); q += 8;
            if (nc > (len - q) / 40) { ok = false; }   // bounded BEFORE multiplying (no overflow)
            else {
                for (std::uint64_t i = 0; i < nc && ok; ++i) {
                    g_content_settled[registry_journal_detail::read_cid(payload + q)] = registry_journal_detail::get64(payload + q + 32);
                    q += 40;
                }
                if (ok) {
                    const std::uint64_t nv2 = registry_journal_detail::get64(payload + q); q += 8;
                    if (nv2 > (len - q) / 40) ok = false;
                    for (std::uint64_t i = 0; i < nv2 && ok; ++i) {
                        g_content_settled_v2[registry_journal_detail::read_cid(payload + q)] = registry_journal_detail::get64(payload + q + 32);
                        q += 40;
                    }
                }
                if (ok) {
                    const std::uint64_t nch = registry_journal_detail::get64(payload + q); q += 8;
                    if (nch != (len - q - 8) / (32 + 13 * 32 + 8) || q + nch * (32 + 13 * 32 + 8) != len - 8) ok = false;   // [next_work_id(8)] follows
                    for (std::uint64_t i = 0; i < nch && ok; ++i) {
                        const auto parent = registry_journal_detail::read_cid(payload + q);
                        g_chain_commits[parent] = registry_journal_detail::read_chain_commit(payload + q + 32);
                        g_chain_epochs[parent] = registry_journal_detail::get64(payload + q + 32 + 13 * 32);
                        q += 32 + 13 * 32 + 8;
                    }
                    g_content_remote_marked = 0;
                    for (const auto& kv : g_content_settled) if (kv.second == CONTENT_REMOTE) ++g_content_remote_marked;
                }
                if (ok && q + 8 == len) {
                    const std::uint64_t nwid = registry_journal_detail::get64(payload + q);
                    if (nwid > g_next_work_id.load()) g_next_work_id.store(nwid);   // work ids never repeat across a restart
                    q += 8;
                } else if (ok) {
                    ok = false;
                }
            }
        } else {
            ok = false;   // an unknown record type: the chain is intact but this build cannot read it
        }
        if (!ok) {
            if (why) *why = "journal record " + std::to_string(g_journal_records) + " (type " + std::to_string(type) + " len " + std::to_string(len) +
                            ") is malformed for this build — refusing to boot (fail-closed)";
            return false;
        }
        ++g_journal_records;
        off += hdr + (std::size_t)len + 32;
    }
    g_journal_bytes = off;
    if (off != total) {   // torn tail: truncate to the last complete record
        std::FILE* t = std::fopen(path.c_str(), "r+b");
        if (t) {
            if (::ftruncate(fileno(t), (off_t)off) != 0 && why)
                *why = "";   // reported by the counters (the node boots: the tail was already rejected)
            std::fclose(t);
        }
    }
    f = registry_journal_detail::open_append_private(path, nullptr);
    if (!f) { if (why) *why = "cannot reopen " + path + ": " + std::strerror(errno); return false; }
    g_registry_journal = f;
    g_registry_journal_path = path;
    return true;
}

// append one record (fsync'd). No-op (NotOpen) in volatile mode. FAIL-CLOSED:
// on the first write/flush/sync failure the journal is POISONED, the running
// hash does NOT advance, and every later append returns Poisoned.
inline JournalStatus registry_journal_append(std::uint8_t type, const std::vector<std::uint8_t>& payload) {
    std::lock_guard<std::mutex> lk(g_journal_mutex);
    if (!g_registry_journal) return JournalStatus::NotOpen;
    if (g_journal_poisoned) { ++g_journal_failed_appends; return JournalStatus::Poisoned; }
    std::vector<std::uint8_t> rec;
    rec.push_back(type);
    registry_journal_detail::put16(rec, (std::uint16_t)payload.size());
    rec.insert(rec.end(), payload.begin(), payload.end());
    const auto next = registry_journal_detail::chain_of(g_journal_chain, type, (std::uint16_t)payload.size(), payload.data());
    registry_journal_detail::put32(rec, next);
    JournalStatus st = JournalStatus::Ok;
    int err = 0;
    if (std::fwrite(rec.data(), 1, rec.size(), g_registry_journal) != rec.size()) { st = JournalStatus::WriteFailed; err = errno ? errno : EIO; }
    else if (std::fflush(g_registry_journal) != 0) { st = JournalStatus::FlushFailed; err = errno ? errno : EIO; }
    else {   // P21 (DEF-452): fsync with EINTR retry — an interrupted fsync must not be read as failure
        while (::fsync(::fileno(g_registry_journal)) != 0) {
            if (errno == EINTR) continue;
            st = JournalStatus::SyncFailed; err = errno; break;
        }
    }
    if (st != JournalStatus::Ok) {
        g_journal_poisoned = true;
        ++g_journal_failed_appends;
        g_journal_error = std::string(journal_status_name(st)) + " on record type " + std::to_string(type) +
                          " (" + std::to_string(rec.size()) + " B): " + std::strerror(err);
        std::fprintf(stderr, "[registry] journal %s: %s — POISONED; settlement credit is REFUSED until the node is "
                             "restarted with a healthy journal (fail-closed, DEF-443)\n",
                     g_registry_journal_path.c_str(), g_journal_error.c_str());
        return st;   // the on-disk tail may be torn: the next replay drops it
    }
    g_journal_chain = next;          // advances ONLY after a confirmed sync
    g_journal_bytes += rec.size();
    ++g_journal_records;
    return JournalStatus::Ok;
}
// ONE durable record per settlement: both content identities + the work id +
// (optionally) the chain commitment. The caller credits ONLY on Ok.
inline JournalStatus journal_settle_record(const usefulwork::ContentId& v1, const usefulwork::ContentId& v2,
                                           std::uint64_t work_id, bool with_chain,
                                           const usefulchain::ChainCommit& cc, std::uint64_t epoch) {
    if (!g_registry_journal) return JournalStatus::NotOpen;
    std::vector<std::uint8_t> pl(v1.begin(), v1.end());
    pl.insert(pl.end(), v2.begin(), v2.end());
    registry_journal_detail::put64(pl, work_id);
    pl.push_back(with_chain ? 1 : 0);
    if (with_chain) {
        registry_journal_detail::put_chain_commit(pl, cc);
        registry_journal_detail::put64(pl, epoch);
    }
    return registry_journal_append(JREC_SETTLE, pl);
}
// the settled-elsewhere mark (the content decree law); returns 1 when NEW, 0 when
// the content is already known (settled locally or marked), -1 on a durable
// write failure (the in-memory mark stays: it only ever REFUSES credit).
inline int mark_content_remote(const usefulwork::ContentId& cid, std::uint64_t member, std::uint64_t epoch,
                               const std::array<std::uint8_t, 32>& claim_id) {
    {   std::lock_guard<std::mutex> lk(g_work_mutex);   // the registry's lock (the duplicate gate reads under it)
        if (g_content_settled.count(cid)) return 0;
        g_content_settled[cid] = CONTENT_REMOTE;
        g_content_remote_attr[cid] = RemoteMark{member, epoch, claim_id}; }
    ++g_content_remote_marked;
    if (g_registry_journal) {
        std::vector<std::uint8_t> pl(cid.begin(), cid.end());
        registry_journal_detail::put64(pl, member);
        registry_journal_detail::put64(pl, epoch);
        pl.insert(pl.end(), claim_id.begin(), claim_id.end());
        if (registry_journal_append(JREC_REMOTE, pl) != JournalStatus::Ok) return -1;
    }
    return 1;
}
// COMPACTION (DEF-443): rewrite the journal as ONE snapshot record of the whole
// registry state, chained from the current tip; the previous file is kept as
// <path>.prev. Called from the main loop's tick (never under a registry lock).
// Lock order: work -> chain -> journal (journal is always last).
inline bool registry_journal_snapshot(std::string* why = nullptr) {
    // Lock order work -> chain -> journal (the journal mutex is ALWAYS last): the
    // registry state is copied out first, then the journal is locked for the write.
    std::vector<std::uint8_t> state;
    {
        std::lock_guard<std::mutex> lw(g_work_mutex);
        registry_journal_detail::put64(state, g_content_settled.size());
        for (const auto& kv : g_content_settled) {
            registry_journal_detail::put32(state, kv.first);
            registry_journal_detail::put64(state, kv.second);
        }
        registry_journal_detail::put64(state, g_content_settled_v2.size());
        for (const auto& kv : g_content_settled_v2) {
            registry_journal_detail::put32(state, kv.first);
            registry_journal_detail::put64(state, kv.second);
        }
    }
    {
        std::lock_guard<std::mutex> lc(g_chain_mutex);
        registry_journal_detail::put64(state, g_chain_commits.size());
        for (const auto& kv : g_chain_commits) {
            registry_journal_detail::put32(state, kv.first);
            registry_journal_detail::put_chain_commit(state, kv.second);
            registry_journal_detail::put64(state, g_chain_epochs.count(kv.first) ? g_chain_epochs.at(kv.first) : 0);
        }
        registry_journal_detail::put64(state, g_next_work_id.load());   // P20 (DEF-444): work ids never repeat across a restart
    }
    std::lock_guard<std::mutex> lj(g_journal_mutex);
    if (!g_registry_journal || g_journal_poisoned) { if (why) *why = "journal not open or poisoned"; return false; }
    std::vector<std::uint8_t> pl;
    registry_journal_detail::put32(pl, g_journal_chain);   // the tip this snapshot COMPACTS (continuity record)
    pl.insert(pl.end(), state.begin(), state.end());
    // EXTENDED record for the snapshot: type(1) | 0xFFFF | len(4, LE) | payload | chain(32)
    // chain = SHA256(0^32 || type || 0xFFFF || le32(len) || payload): a snapshot is ALWAYS the first
    // record of a fresh file, so its predecessor is the zero tip; the tip it compacted rides INSIDE
    // the payload. The 0xFFFF prefix can never be confused with a 16-bit record.
    std::vector<std::uint8_t> cat;
    registry_journal_detail::put32(cat, std::array<std::uint8_t, 32>{});
    cat.push_back(JREC_SNAPSHOT);
    cat.push_back(0xFF); cat.push_back(0xFF);
    for (int k = 0; k < 4; ++k) cat.push_back((std::uint8_t)((std::uint32_t)pl.size() >> (8 * k)));
    cat.insert(cat.end(), pl.begin(), pl.end());
    std::array<std::uint8_t, 32> h{};
    digest::sha256(cat.data(), cat.size(), h.data());
    std::vector<std::uint8_t> out;
    out.push_back(JREC_SNAPSHOT);
    out.push_back(0xFF); out.push_back(0xFF);
    for (int k = 0; k < 4; ++k) out.push_back((std::uint8_t)((std::uint32_t)pl.size() >> (8 * k)));
    out.insert(out.end(), pl.begin(), pl.end());
    registry_journal_detail::put32(out, h);
    const std::string tmp = g_registry_journal_path + ".tmp";
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) { if (why) *why = std::string("cannot create snapshot: ") + std::strerror(errno); return false; }
    // P21 (DEF-452, the snapshot durability law): every step below CHECKS its
    // result and reports the failure; nothing is ignored. A short write is
    // retried until the whole buffer is durable; fsync, link, rename and the
    // directory fsync are all checked; a reopen failure POISONS the journal
    // (the P20 code nulled the handle and silently credited memory-only).
    bool wok = true;
    {   // the complete write loop (write() may write fewer bytes than asked)
        std::size_t off = 0;
        while (off < out.size()) {
            const ssize_t w = ::write(fd, out.data() + off, out.size() - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                wok = false; break;
            }
            off += (std::size_t)w;
        }
    }
    if (wok) {
        // fsync with EINTR retry
        while (::fsync(fd) != 0) { if (errno != EINTR) { wok = false; break; } }
    }
    if (::close(fd) != 0 && wok) wok = false;
    if (!wok) { ::unlink(tmp.c_str()); if (why) *why = "snapshot write/sync failed"; return false; }
    // ONE atomic replace: rename(tmp, journal) is atomic on POSIX; the old generation is
    // kept as .prev through a hard link made BEFORE the replace (never a two-rename window)
    const std::string prev = g_registry_journal_path + ".prev";
    ::unlink(prev.c_str());
    while (::link(g_registry_journal_path.c_str(), prev.c_str()) != 0) {
        if (errno == EINTR) continue;
        if (why) *why = std::string("cannot preserve the previous generation: ") + std::strerror(errno);
        ::unlink(tmp.c_str());
        return false;
    }
    while (::rename(tmp.c_str(), g_registry_journal_path.c_str()) != 0) {
        if (errno == EINTR) continue;
        if (why) *why = std::string("cannot install the snapshot: ") + std::strerror(errno);
        ::unlink(tmp.c_str());
        return false;
    }
    {   // the directory entry must be durable too (CHECKED: an ignored failure here
        // leaves the rename un-durable — a crash could resurrect the old generation)
        // the directory of the journal: a path with no slash lives in "." (the P20
        // derivation returned the WHOLE path for "settled_registry.jnl", so the
        // directory fsync silently never ran on the default path — snapshot audit F1)
        const std::string dir = g_registry_journal_path.find_last_of('/') == std::string::npos
                              ? std::string(".") : g_registry_journal_path.substr(0, g_registry_journal_path.find_last_of('/'));
        const int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY);
        if (dfd < 0) {
            if (why) *why = std::string("cannot open the journal directory: ") + std::strerror(errno);
            g_journal_poisoned = true; g_journal_error = "snapshot directory fsync failed (open)";
            return false;
        }
        bool dok = true;
        while (::fsync(dfd) != 0) { if (errno != EINTR) { dok = false; break; } }
        if (::close(dfd) != 0 && dok) dok = false;
        if (!dok) {
            if (why) *why = "the snapshot rename is not durable (directory fsync failed)";
            g_journal_poisoned = true; g_journal_error = "snapshot directory fsync failed";
            return false;
        }
    }
    std::fclose(g_registry_journal);
    g_registry_journal = registry_journal_detail::open_append_private(g_registry_journal_path, nullptr);
    if (!g_registry_journal) {
        // the snapshot IS installed and durable, but this process can no longer append:
        // poison so every later settlement is REFUSED until restart (never memory-only credit)
        if (why) *why = "cannot reopen the snapshot";
        g_journal_poisoned = true; g_journal_error = "cannot reopen the snapshot after compaction";
        return false;
    }
    g_journal_chain = h;
    g_journal_bytes = out.size();
    g_journal_records = 1;
    ++g_journal_snapshots;
    return true;
}

// P15 (DEF-432): the QUEUE-ADMISSION bound — a proof-verifying node skips
// the n^3 recompute but still pays O(n^2) + sum-check per claim, so an
// unbounded queue is a CPU/memory DoS surface (the external review's
// "bounded queue admission"). --queue-cap N (default 64 QUEUED items;
// 0 = explicitly unbounded): at cap a new claim is a LOUD 429 named
// QUEUE_FULL with no work id consumed — the rate limit bounds one key's
// request rate, this bounds the node's total admitted backlog.
inline std::uint64_t g_queue_cap = 64;

// P13 (DEF-429): the shape law — "padded" (default: the historical n^3 law
// bit-for-bit unchanged) | "exact" (rows_m claims pay the SEMANTIC m*n*n and
// the tail law extends to the 65^2 per-claim floor). A LOUD boot flag
// (--shape-law) per the CA-R398 no-silent-default discipline; declaring
// rows_m on a padded-law node is a loud 400, never a silent downgrade.
inline std::string g_shape_law = "padded";
inline std::uint64_t g_shape_semantic_claims = 0;
inline std::uint64_t g_shape_semantic_macs = 0;

// P13 (CA-R403): the LAST claim's INTERNAL proof economics, measured at the
// worker site: gemm recompute / proof generation / proof verification
// wall-clocks and the proof's structural size — reported SEPARATELY (the
// review's exact ask), never bundled into one end-to-end latency. The
// benchmark reads it from /verifier. Wall-clocks are INTEGER MICROSECONDS
// (DEC-090: the numeric core stays float-free; the JSON layer prints
// ms as us/1000 with an integer fraction).
struct ProofMetrics {
    std::uint64_t work_id = 0;
    unsigned n = 0;
    std::uint64_t gemm_us = 0, prove_us = 0, verify_us = 0;
    std::size_t proof_struct_bytes = 0;   // the IN-MEMORY sizeof(GemmProofV2) (512 B class)
    std::size_t proof_wire_bytes = 0;     // P16: the SERIALIZED transport size (the proofserde v1 blob; 0 = never serialized, i.e. the recompute path verifies in-process)
    std::size_t proof_rounds = 0;
};
inline ProofMetrics g_last_proof_metrics;
inline std::mutex g_proof_metrics_mutex;

// ---- Phase 6.3: API authentication ----
inline std::map<std::string, bool> g_valid_keys;  // key -> active
inline std::map<std::string, std::uint64_t> g_rate_limit;  // key -> request count
inline std::chrono::steady_clock::time_point g_rate_window_start;
static constexpr unsigned RATE_LIMIT_PER_MIN = 10;

inline bool validate_api_key(const std::string& key) {
    auto it = g_valid_keys.find(key);
    return it != g_valid_keys.end() && it->second;
}
inline bool check_rate_limit(const std::string& key) {
    // DEF-359: TRUE sliding window — AFE caught the original never
    // resetting (10 requests ever = blocked forever). Each key's count
    // resets after 60s (shared window, testnet-simple).
    auto now = std::chrono::steady_clock::now();
    auto it = g_rate_limit.find(key);
    if (it == g_rate_limit.end() ||
        std::chrono::duration_cast<std::chrono::seconds>(now - g_rate_window_start).count() >= 60) {
        g_rate_limit[key] = 1;
        g_rate_window_start = now;
        return true;
    }
    if (it->second >= RATE_LIMIT_PER_MIN) return false;
    it->second++;
    return true;
}

// Phase 6.17 v2 s3: the TESTNET CPU-fold band. The 6.16 verdict was the
// default: n>64 on the CPU backend risks the heartbeat. s4 (DEC-s4) replaced
// the folklore with a receipt: tools/rung_probe.cpp measured the tier-2
// recompute ladder on the node's hardware class — 256^3 = 16.8M MACs lands
// inside the once-per-pool budget, 512^3 does not. The band is RAISED to the
// measured edge and cites the receipt. Still loud, still bounded, still
// default OFF: 64 < n <= 256, honest label on every response it touches,
// startup override print when active.
inline bool cpu_fold_band_allowed(unsigned n) noexcept {
    if (n <= 64 || n > g_claim_n_max) return false;
    const char* e = std::getenv("HSMA_TESTNET_CPU_FOLD");
    return e != nullptr && e[0] != '\0' && e[0] != '0';
}


// build the JSON API response
inline std::string build_json(const NodeState& ns) noexcept {
    char buf[4096];
    std::snprintf(buf, sizeof(buf),
        "{\n"
        "  \"network\": \"hsma-testnet\",\n"
        "  \"version\": \"%s\",\n"
        "  \"epoch\": %u,\n"
        "  \"decree_count\": %u,\n"
        "  \"k_entries\": %u,\n"
        "  \"state_root\": \"%s\",\n"
        "  \"pi_e_status\": \"%s\",\n"
        "  \"pi_e_size\": %u,\n"
        "  \"total_constraints\": %u,\n"
        "  \"total_vars\": %u,\n"
        "  \"peers\": %zu,\n"
        "  \"p2p_port\": %u,\n"
        "  \"pouw_inner\": %u,\n"
        "  \"pouw_weight\": %llu,\n"
        "  \"pouw_verify\": \"%s\",\n"
        "  \"uptime_s\": %llu,\n"
        "  \"hb_consensus\": %llu,\n"
        "  \"demand_policy\": \"%s\",\n"
        "  \"shape_law\": \"%s\",\n"
        "  \"verify_mode\": \"%s\", \"challenge_law\": \"%s\",\n"
        "  \"registry_law\": \"%s\", \"decree_law\": \"%s\",\n"
        "  \"content_decrees\": {\"received\": %llu, \"bound\": %llu, \"marked\": %llu, \"unattributed\": %llu, \"dropped_unbound\": %llu, \"bad_signature\": %llu, \"conflicts\": %llu, \"forwarded_on_connect\": %llu, \"law\": \"DEF-445/450\"},\n"
        "  \"decree_v2\": {\"accepted\": %llu, \"stale_epoch\": %llu, \"tip_mismatch\": %llu, \"parent_tip\": %llu},\n"
        "  \"content_conflicts_by_identity\": %llu,\n"
        "  \"registry_journal\": {\"records\": %llu, \"torn_tail_dropped\": %llu, \"content_marked_remote\": %llu, \"law\": \"DEF-440/DEF-441/DEF-443\", "
        "\"poisoned\": %s, \"error\": \"%s\", \"failed_appends\": %llu, \"settlements_refused\": %llu, \"snapshots\": %llu, \"bytes\": %llu, \"snapshot_records\": %llu},\n"
        "  \"chain_bounds\": {\"cap\": %llu, \"quota_epoch\": %llu, \"retention_epochs\": %llu, \"law\": \"DEF-430\"},\n"
        "  \"queue_cap\": %llu,\n"
        "  \"demand_law\": \"DEF-427 (P1 registered models + P2 dataset provenance; docs/ECONOMIC_USEFULNESS_DESIGN.md)\",\n"
        "  \"chain_law\": \"DEF-428 node-enforced verified-artifact chain edges + DEF-431 the certified quantized-softmax op (docs/PROTOCOL_REVIEW_PACKET.md)\"\n"
        "}",
        ns.version.c_str(), ns.epoch, ns.decree_count, ns.k_entries,
        ns.state_root_hex.c_str(), ns.pi_e_status.c_str(), ns.pi_e_size,
        ns.total_rows, ns.total_vars, ns.peer_count, ns.port,
        ns.pouw_inner, (unsigned long long)ns.pouw_weight, ns.pouw_verify.c_str(),
        (unsigned long long)ns.uptime_s, (unsigned long long)ns.hb_consensus,
        g_demand_policy.c_str(), g_shape_law.c_str(), g_verify_mode.c_str(), pouw::g_challenge_law, g_registry_law.c_str(), g_decree_law.c_str(),
        (unsigned long long)g_content_decrees_received, (unsigned long long)g_content_decrees_bound, (unsigned long long)g_content_remote_marked,
        (unsigned long long)g_content_decrees_unattributed, (unsigned long long)g_content_decrees_dropped, (unsigned long long)g_content_decrees_badsig,
        (unsigned long long)g_content_conflicts, (unsigned long long)g_content_forwarded, (unsigned long long)g_decree_v2_accepted, (unsigned long long)g_decree_v2_stale, (unsigned long long)g_decree_v2_tip_mismatch, (unsigned long long)g_decree_v2_parent_tip, (unsigned long long)explorer_detail_conflict_count(), (unsigned long long)g_journal_records, (unsigned long long)g_journal_torn_tail, (unsigned long long)g_content_remote_marked,
        g_journal_poisoned ? "true" : "false", g_journal_error.c_str(), (unsigned long long)g_journal_failed_appends,
        (unsigned long long)g_journal_settle_refused, (unsigned long long)g_journal_snapshots, (unsigned long long)g_journal_bytes,
        (unsigned long long)g_registry_snapshot_records,         (unsigned long long)g_chain_cap,
        (unsigned long long)g_chain_quota_epoch,
        (unsigned long long)g_chain_retention_epochs,
        (unsigned long long)g_queue_cap);
    return std::string(buf);
}

// build the HTML dashboard
inline std::string build_html(const NodeState& ns) noexcept {
    char buf[8192];
    std::snprintf(buf, sizeof(buf),
        R"html(<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>HSMA Epoch Explorer</title>
<style>
body { font-family: monospace; background: #1a1a2e; color: #e0e0e0; margin: 20px; }
h1 { color: #00ff88; border-bottom: 2px solid #00ff88; padding-bottom: 10px; }
.card { background: #16213e; border-radius: 8px; padding: 15px; margin: 10px 0; border-left: 4px solid #00ff88; }
.label { color: #888; font-size: 0.9em; }
.value { color: #00ff88; font-size: 1.2em; font-weight: bold; }
.accept { color: #00ff88; }
.grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
</style>
</head>
<body>
<h1>HSMA Epoch Explorer</h1>
<div class="grid">
<div class="card"><div class="label">Epoch</div><div class="value">%u</div></div>
<div class="card"><div class="label">Decree Entries</div><div class="value">%u / %u</div></div>
<div class="card"><div class="label">State Root</div><div class="value" style="font-size:0.8em; word-break:break-all;">%s</div></div>
<div class="card"><div class="label">pi_E Status</div><div class="value %s">%s</div></div>
<div class="card"><div class="label">pi_E Size</div><div class="value">%u bytes</div></div>
<div class="card"><div class="label">Total Constraints</div><div class="value">%u</div></div>
<div class="card"><div class="label">Total Variables</div><div class="value">%u</div></div>
<div class="card"><div class="label">Connected Peers</div><div class="value">%zu</div></div>
<div class="card"><div class="label">P2P Port</div><div class="value">%u</div></div>
<div class="card"><div class="label">PoUW Weight</div><div class="value">%llu <span style="font-size:0.55em;color:#888;">= %u&#179; verified MACs, %s</span></div></div>
<div class="card"><div class="label">Version</div><div class="value">%s</div></div>
</div>
</div>

<div class="card" style="margin-top:20px; border-left:4px solid #00aaff;">
<div class="label" style="color:#00aaff;">🚀 SUBMISSION API — Submit AI workloads</div>
<div style="margin-top:10px; font-size:0.85em; color:#aaa;">
<p><b>POST /submit_gemm</b> — Submit a GEMM verification workload</p>
<pre style="background:#0d0d1a; padding:8px; border-radius:4px; overflow-x:auto;">curl -X POST http://HOST:PORT/submit_gemm -d '{"n":64}'</pre>
<p><b>POST /register_model</b> — Register an AI model for verified inference</p>
<pre style="background:#0d0d1a; padding:8px; border-radius:4px;">curl -X POST http://HOST:PORT/register_model -d '{"model_id":1}'</pre>
<p><b>GET /fleet</b> — Fleet statistics</p>
<pre style="background:#0d0d1a; padding:8px; border-radius:4px;">curl http://HOST:PORT/fleet</pre>
<p><b>GET /api</b> — Full JSON status</p>
<p><b>GET /verifier</b> — The rotating epoch-verifier receipt (6.17 v2 s2)</p>
<pre style="background:#0d0d1a; padding:8px; border-radius:4px;">curl http://HOST:PORT/verifier</pre>
<p><b>GET /api_key</b> — Get your own API key instantly (self-serve, no signup)</p>
<pre style="background:#0d0d1a; padding:8px; border-radius:4px;">curl http://HOST:PORT/api_key</pre>
</div>
</div>

<div class="card" style="border-left:4px solid #ffaa00;">
<div class="label" style="color:#ffaa00;">🏗️ MORE ENDPOINTS COMING</div>
<div style="margin-top:5px; font-size:0.85em; color:#888;">
Workload queue · Model inference · Result verification · Payment integration
</div>
</div>

<p style="color:#666; margin-top:20px;">HSMA Testnet — Holographic Spin-Manifold Architecture</p>
</body>
</html>)html",
        ns.epoch, ns.decree_count, ns.k_entries,
        ns.state_root_hex.c_str(),
        std::strstr(ns.pi_e_status.c_str(), "ACCEPT") ? "accept" : "pending",
        ns.pi_e_status.c_str(),
        ns.pi_e_size,
        ns.total_rows, ns.total_vars, ns.peer_count, ns.port,
        (unsigned long long)ns.pouw_weight, ns.pouw_inner, ns.pouw_verify.c_str(),
        ns.version.c_str());
    return std::string(buf);
}

// serve one HTTP request (blocking)
// DEF-301: defined IN the header (inline) — any TU linking serve_request,
// tests included, must resolve every symbol the header's code calls.
// (api_register_model removed in s4 — it was the print-and-forget theater
// the real registry replaced; the class now prints its own receipts.)

// Phase 6.18-pre: partner API keys — loaded once from api_keys.txt at first
// request (restart-surviving). One key per line. The founder key is
// guaranteed too (testnet scope).
inline void load_api_keys_once() noexcept {
    static bool loaded = false;
    if (loaded) return;
    loaded = true;
    std::ifstream kf("api_keys.txt");
    std::string line;
    while (std::getline(kf, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        if (!line.empty()) g_valid_keys[line] = true;
    }
}

// DEF-425: whitespace-tolerant JSON member lookup — returns the position of
// the FIRST VALUE CHARACTER for the quoted member name `key` ("\"n\"",
// "\"a\"", "\"model_id\"", ...), or npos. The hand-rolled parser used to
// search literals like `"n":` and `"a":"` — a body with whitespace around
// the colon (standard JSON encoders emit both forms) silently MISSED the
// member: for a/b that meant silent faucet substitution (a wrong-workload
// hazard), for n a silent default to the fleet band.
inline std::size_t json_member_pos(const std::string& t, const char* key) noexcept {
    const auto kp = t.find(key);
    if (kp == std::string::npos) return std::string::npos;
    std::size_t i = kp + std::strlen(key);
    auto ws = [&]() {
        while (i < t.size() && (t[i] == ' ' || t[i] == '\t' || t[i] == '\r' || t[i] == '\n')) ++i;
    };
    ws();
    if (i >= t.size() || t[i] != ':') return std::string::npos;
    ++i; ws();
    return i;
}
// the string-value form: the position of the first char INSIDE the string
inline std::size_t json_member_str(const std::string& t, const char* key) noexcept {
    const auto p = json_member_pos(t, key);
    if (p == std::string::npos || p >= t.size() || t[p] != '"') return std::string::npos;
    return p + 1;
}
// P23 (DEF-465) / P24 hardened: read a file-named claim member (a_file / b_file /
// c_file / proof_file / weights_file / batch_file) from --large-claim-dir as RAW
// canonical LE bytes. Plain file name only (no path separator, no ".."), whitespace-
// tolerant JSON key lookup (DEF-425), regular-file-only (no symlinks, FIFOs or devices),
// and bounded by max_bytes BEFORE allocation.
inline bool read_claim_file(const std::string& post_body, const char* member,
                            std::vector<std::uint8_t>& out, std::string& why,
                            std::size_t max_bytes = ((std::size_t)1 << 33)) {
    const std::string qkey = "\"" + std::string(member) + "\"";
    const std::size_t vp = json_member_pos(post_body, qkey.c_str());
    if (vp == std::string::npos) return true;                 // not named: nothing to do
    if (g_large_claim_dir.empty()) { why = std::string(member) + " requires --large-claim-dir (DEF-465)"; return false; }
    if (vp >= post_body.size() || post_body[vp] != '"') { why = std::string(member) + " is malformed"; return false; }
    const std::size_t q2 = post_body.find('"', vp + 1);
    if (q2 == std::string::npos) { why = std::string(member) + " is malformed"; return false; }
    const std::string name = post_body.substr(vp + 1, q2 - vp - 1);
    if (name.empty() || name.size() > 128 || name.find('/') != std::string::npos ||
        name.find('\\') != std::string::npos || name.find("..") != std::string::npos) {
        why = std::string(member) + " must be a plain file name"; return false;
    }
    const std::string full = g_large_claim_dir + "/" + name;
#ifndef _WIN32
    struct stat lst{};
    if (::lstat(full.c_str(), &lst) != 0 || !S_ISREG(lst.st_mode)) {
        why = std::string(member) + " cannot be opened"; return false;
    }
    int flags = O_RDONLY | O_NONBLOCK;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    const int fd = ::open(full.c_str(), flags);
    if (fd < 0) { why = std::string(member) + " cannot be opened"; return false; }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        why = std::string(member) + " cannot be opened"; return false;
    }
    if (st.st_size < 0 || (std::uint64_t)st.st_size > (std::uint64_t)max_bytes) {
        ::close(fd);
        why = std::string(member) + " exceeds allowed byte bound"; return false;
    }
    out.clear();
    out.reserve((std::size_t)st.st_size);
    std::uint8_t tmp[65536];
    for (;;) {
        const ssize_t r = ::read(fd, tmp, sizeof(tmp));
        if (r == 0) break;
        if (r < 0) {
            if (errno == EINTR) continue;
            ::close(fd); out.clear();
            why = std::string(member) + " cannot be opened"; return false;
        }
        if (out.size() + (std::size_t)r > max_bytes) {
            ::close(fd); out.clear();
            why = std::string(member) + " exceeds allowed byte bound"; return false;
        }
        out.insert(out.end(), tmp, tmp + r);
    }
    ::close(fd);
    return true;
#else
    std::FILE* fp = std::fopen(full.c_str(), "rb");
    if (!fp) { why = std::string(member) + " cannot be opened"; return false; }
    out.clear();
    std::uint8_t tmp[65536]; std::size_t r;
    while ((r = std::fread(tmp, 1, sizeof(tmp), fp)) > 0) {
        if (out.size() + r > max_bytes) {
            std::fclose(fp); out.clear();
            why = std::string(member) + " exceeds allowed byte bound"; return false;
        }
        out.insert(out.end(), tmp, tmp + r);
    }
    std::fclose(fp);
    return true;
#endif
}
inline void serve_request(int fd, const NodeState& ns) noexcept {
    load_api_keys_once();
    // Phase 6.3: seed the founder's testnet key (idempotent)
    g_valid_keys["hsma_founder_testnet_key"] = true;

    // Phase 6.11: full-request read — the old single 4KB recv was the
    // ingestion wall (CA-R296). Headers until \r\n\r\n, then the
    // Content-Length body, capped. SO_RCVTIMEO (set at accept) bounds
    // every recv — the loop cannot hang.
    // P23 (DEF-464): the body cap is a boot flag. The 16 MiB constant capped the
    // claimable shape at n ~ 360 over the JSON-hex transport (a and b alone are
    // 2 x 32 n^2 hex characters); the 10,000 x 10,000 target needs ~20 GB over
    // that transport, which is why the large-shape path registers the model and
    // delivers the batch as binary (--large-claim, DEF-465). The DEFAULT is
    // unchanged (CA-R398).
    std::string req;
    req.reserve(8192);
    {
        char tmp[16384];
        std::size_t hdr_end = std::string::npos, want = std::string::npos;
        while (req.size() < INGEST_CAP) {
            const ssize_t r = recv(fd, tmp, sizeof(tmp), 0);
            if (r <= 0) break;
            req.append(tmp, (std::size_t)r);
            if (hdr_end == std::string::npos) hdr_end = req.find("\r\n\r\n");
            if (hdr_end != std::string::npos && want == std::string::npos) {
                want = hdr_end + 4;
                std::size_t clp = req.find("Content-Length:");
                if (clp == std::string::npos || clp > hdr_end) clp = req.find("content-length:");
                if (clp != std::string::npos && clp < hdr_end)
                    want += (std::size_t)std::strtoul(req.c_str() + clp + 15, nullptr, 10);
            }
            if (want != std::string::npos && req.size() >= want) break;
        }
    }
    if (req.empty()) { close(fd); return; }
    const char* RQ = req.c_str(); // unified view (CA-R265)
    
    std::string method, path;
    {   // extract method + path from "METHOD /path HTTP/1.1"
        const char* sp1 = std::strstr(RQ, " ");
        if (sp1) {
            method.assign(RQ, sp1 - RQ);   // DEF-304: ptr+len form — the 2-arg string overload (str, pos) means 'pos to end', not 'len bytes'
            const char* sp2 = std::strstr(sp1 + 1, " ");
            if (sp2) path.assign(sp1 + 1, sp2 - sp1 - 1);
        }
    }
    
    std::string post_body;
    {   auto bp = std::strstr(RQ, "\r\n\r\n");
        if (bp) post_body = std::string(bp + 4);
    }
    std::string body, content_type;

    // Phase 6.3: extract Authorization header
    std::string auth_key;
    {   auto auth_hdr = std::strstr(RQ, "Authorization: Bearer ");
        if (auth_hdr) {
            const char* astart = auth_hdr + strlen("Authorization: Bearer ");
            const char* aend = std::strstr(astart, "\r\n");
            if (aend) auth_key.assign(astart, aend - astart);
        }
    }

    // Phase 6.3: auth check for POST routes
    if (method == "POST") {
        if (auth_key.empty() || !validate_api_key(auth_key)) {
            std::string err = "{\"error\":\"invalid API key\"}";
            std::string err_resp = "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: "
                + std::to_string(err.size()) + "\r\nConnection: close\r\n\r\n" + err;
            send(fd, err_resp.c_str(), err_resp.size(), 0);
            close(fd);
            return;
        }
        if (!check_rate_limit(auth_key)) {
            std::string err2 = "{\"error\":\"rate limit exceeded (10 submissions/min — GET routes are unlimited)\"}";
            std::string err_resp2 = "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nRetry-After: 60\r\nContent-Length: "
                + std::to_string(err2.size()) + "\r\nConnection: close\r\n\r\n" + err2;
            send(fd, err_resp2.c_str(), err_resp2.size(), 0);
            close(fd);
            return;
        }
    }

    // Phase 6.18: SELF-SERVE API KEYS — the permissionless principle.
    // Anyone generates their own key instantly (the Bitcoin-address model:
    // no approval, no human). The key ties actions to an identity for
    // rate limiting + revocation. Spam defenses are the existing ones:
    // per-key rate limits + tier clamps + honest labels.
    if (method == "GET" && path == "/api_key") {
        std::uint8_t raw[24];
        {   // os-random key material
            std::ifstream urand("/dev/urandom", std::ios::binary);
            urand.read(reinterpret_cast<char*>(raw), sizeof(raw));
        }
        char khex[49] = {};
        for (int k = 0; k < 24; ++k)
            std::snprintf(khex + k*2, 3, "%02x", raw[k]);
        std::string key = std::string("hsma_") + khex;
        // persist: append to api_keys.txt (the loader picks it up for ALL
        // nodes on next restart; this node accepts it immediately)
        {   std::ofstream kf("api_keys.txt", std::ios::app);
            kf << key << "\n";
        }
        g_valid_keys[key] = true;   // this node: live now
        char kb[160];
        std::snprintf(kb, sizeof(kb),
            "{\"api_key\":\"%s\",\"note\":\"keep private; rate-limited 10/min; works on all nodes after next restart\"}",
            key.c_str());
        body = kb;
        content_type = "application/json";
        // fall through to the response — done
    } else // ── POST routes (Phase 6.1: the submission API) ── (Phase 6.1: the submission API) ──
    if (method == "POST" && path == "/submit_gemm") {
        // DEF-425: the whitespace-tolerant member lookup — a pretty-printed
        // body no longer masquerades as "missing n" (which would default to
        // the fleet band).
        unsigned n = 64;
        {
            const auto np = json_member_pos(post_body, "\"n\"");
            if (np != std::string::npos) {
                n = std::atoi(post_body.c_str() + np);
            // DEF-423 (post-7522f02 external audit): the old code CLAMPED
            // out-of-range n to 64 here — the documented 400 below was DEAD
            // CODE and a submitted n=512 silently ran as n=64. Out-of-range
            // (or unparseable) n is now a hard rejection: the API contract is
            // ENFORCED, not buried under a silent fallback. A missing "n"
            // still defaults to the fleet band (documented behavior).
            if (n == 0 || n > g_claim_n_max) {
                const std::string gb =
                    g_claim_n_max > 256
                        ? "{\"error\":\"n out of range: 1 <= n <= --claim-n-max\",\"max_direct\":" + std::to_string(g_claim_n_max) + "}"
                        : "{\"error\":\"n out of range: 1 <= n <= 256 (n>256 commit-then-deliver 6.11c is not implemented)\",\"max_direct\":256}";
                const std::string gr = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: "
                    + std::to_string(gb.size()) + "\r\nConnection: close\r\n\r\n" + gb;
                send(fd, gr.c_str(), gr.size(), 0);
                close(fd);
                return;
            }
            }
        }
        // Phase 6.16 verdict: fleet-verifiable = 64 (615ms verify, fits epoch cadence).
// GPU nodes may submit up to 256 — anchor-verified only (9.8s/claim: too costly
// for fleet cross-verification; the response carries the honest label).
        if (n > 64 && !pouw::gpu_available() && !cpu_fold_band_allowed(n)) {
            // P23 (DEF-464): the band follows --claim-n-max; the default text is unchanged
            std::string gb = g_claim_n_max == 256
                ? "{\"error\":\"n>64 requires GPU backend (CPU would stall the heartbeat)\",\"note\":\"CPU-only testnet nodes may set HSMA_TESTNET_CPU_FOLD=1 for the measured receipt band 64<n<=256 (the 6.16 rung_probe receipt)\"}"
                : "{\"error\":\"n>64 requires GPU backend (CPU would stall the heartbeat)\",\"note\":\"CPU-only testnet nodes may set HSMA_TESTNET_CPU_FOLD=1 for the receipt band 64<n<=claim-n-max (here "
                  + std::to_string(g_claim_n_max) + "; raised above the measured 256 rung — testnet receipt only)\"}";
            std::string gr = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: "
                + std::to_string(gb.size()) + "\r\nConnection: close\r\n\r\n" + gb;
            send(fd, gr.c_str(), gr.size(), 0);
            close(fd);
            return;
        }

                    // Phase 6.2: queue the work
            // Phase 6.11: external data ingestion — embedded matrices as hex
            // (canonical LE, n*n fes per matrix). fe_from_le_bytes REJECTS
            // non-canonical encodings (DEC-105): malleability closed at parse.
            // Tags are transport receipts (FNV-1a); ModelCommit binding = 6.11b.
            bool has_in = false;
            std::vector<fp::fe> Ain, Bin;
            std::uint64_t tag_a = 0, tag_b = 0;
            std::array<std::uint8_t, 32> ic{};   // 6.11b: filled inside the hex-parse block below
            // Phase 6.20 (DEC-s4): the model-binding digest (route scope)
            bool model_digest_ready = false;
            pouw::mcommit::Digest32 model_digest{};   // DEF-481: SHA-256 of the submitted bytes
            {
                // DEF-425: whitespace-tolerant a/b lookup (see json_member_pos).
                const std::size_t ap = json_member_str(post_body, "\"a\"");
                const std::size_t bp2 = json_member_str(post_body, "\"b\"");
                // P23 (DEF-465): a file-delivered claim carries "a_file"/"b_file" and NO
                // hex member — the ingest block must run for it too (the bytes, the
                // commitment, the tags and the demand binding all ride this block).
                const bool a_by_file = json_member_pos(post_body, "\"a_file\"") != std::string::npos;
                const bool b_by_file = json_member_pos(post_body, "\"b_file\"") != std::string::npos;
                if ((ap != std::string::npos && a_by_file) || (bp2 != std::string::npos && b_by_file)) {
                    const std::string eb = "{\"error\":\"ambiguous delivery: a member rides either hex (\"a\"/\"b\") or a file (\"a_file\"/\"b_file\"), never both\",\"law\":\"DEF-465 large-claim delivery (fail-closed, no work id consumed)\"}";
                    const std::string er = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: "
                        + std::to_string(eb.size()) + "\r\nConnection: close\r\n\r\n" + eb;
                    send(fd, er.c_str(), er.size(), 0);
                    close(fd);
                    return;
                }
                if (ap != std::string::npos || bp2 != std::string::npos || a_by_file || b_by_file) {
                    auto hexbytes = [](const std::string& t, std::size_t start) -> std::vector<std::uint8_t> {
                        std::vector<std::uint8_t> out;
                        std::size_t i = start;
                        auto hx = [](char c) -> int {
                            if (c >= '0' && c <= '9') return c - '0';
                            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                            return -1; };
                        while (i + 1 < t.size() && t[i] != '"') {
                            const int hi = hx(t[i]), lo = hx(t[i + 1]);
                            if (hi < 0 || lo < 0) { out.clear(); return out; }
                            out.push_back((std::uint8_t)((hi << 4) | lo));
                            i += 2;
                        }
                        return out;
                    };
                    auto rawA = (ap != std::string::npos) ? hexbytes(post_body, ap) : std::vector<std::uint8_t>{};
                    auto rawB = (bp2 != std::string::npos) ? hexbytes(post_body, bp2) : std::vector<std::uint8_t>{};
                    // P23 (DEF-465): THE LARGE-CLAIM DELIVERY. A JSON-hex body caps the
                    // claimable shape at n ~ 360 (a and b alone are 2 x 64 n^2 characters
                    // against the ingest cap); the 10,000 x 10,000 target is ~20 GB of hex.
                    // Behind --large-claim-dir <dir> a submission may name FILES instead:
                    // "a_file"/"b_file"/"c_file"/"proof_file" are names inside that one
                    // directory (no path separators, no ".."), read as RAW canonical LE
                    // bytes — exactly what the hex decoder produces, so every downstream
                    // law (commitment, canonical parse, shape gate, proofserde) is
                    // unchanged. Off by default: a *_file member without the flag is a 400.
                    {   std::string why; std::vector<std::uint8_t> fa, fb;
                        const std::size_t ab_cap = (std::size_t)n * n * 32;
                        if (!read_claim_file(post_body, "a_file", fa, why, ab_cap) || !read_claim_file(post_body, "b_file", fb, why, ab_cap)) {
                            const std::string eb = "{\"error\":\"" + why + "\",\"law\":\"DEF-465 large-claim delivery (fail-closed, no work id consumed)\"}";
                            const std::string er = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: "
                                + std::to_string(eb.size()) + "\r\nConnection: close\r\n\r\n" + eb;
                            send(fd, er.c_str(), er.size(), 0);
                            close(fd);
                            return;
                        }
                        if (!fa.empty()) rawA = fa;
                        if (!fb.empty()) rawB = fb;
                    }
                    {   // 6.11b: the commitment (heap, DEF-315) — fills the route-scope ic
                        std::vector<std::uint8_t> cat(rawA.size() + rawB.size());
                        std::memcpy(cat.data(), rawA.data(), rawA.size());
                        std::memcpy(cat.data() + rawA.size(), rawB.data(), rawB.size());
                        digest::sha256(cat.data(), cat.size(), ic.data());
                    }
                    const std::size_t need = (std::size_t)n * n * 32;
                    auto tofes = [&](const std::vector<std::uint8_t>& raw, std::vector<fp::fe>& out) -> bool {
                        if (raw.size() != need) return false;
                        out.resize(n * n);
                        for (std::size_t k = 0; k < n * n; ++k) {
                            const auto rr = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(raw.data() + k * 32));
                            if (!rr.ok) return false;
                            out[k] = rr.value;
                        }
                        return true;
                    };
                    auto fnv = [](const std::vector<std::uint8_t>& raw) -> std::uint64_t {
                        std::uint64_t h = 14695981039346656037ull;
                        for (std::uint8_t b : raw) { h ^= b; h *= 1099511628211ull; }
                        return h;
                    };
                    if (rawA.size() == need && rawB.size() == need && tofes(rawA, Ain) && tofes(rawB, Bin)) {
                        has_in = true;
                        tag_a = fnv(rawA); tag_b = fnv(rawB);
                        // Phase 6.20 (DEC-s4): the model-binding digest rides
                        // the SUBMITTED bytes (canonical LE, A||B) — the same
                        // bytes the ic commitment covers.
                        std::vector<std::uint8_t> mcat;
                        mcat.reserve(rawA.size() + rawB.size());
                        mcat.insert(mcat.end(), rawA.begin(), rawA.end());
                        mcat.insert(mcat.end(), rawB.begin(), rawB.end());
                        model_digest = pouw::mcommit::weight_digest(mcat.data(), mcat.size());
                        model_digest_ready = true;
                    } else {
                        const std::string eb = "{\"error\":\"ingestion failed: a/b must be hex of n*n canonical 32-byte field elements\"}";
                        const std::string er = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: "
                            + std::to_string(eb.size()) + "\r\nConnection: close\r\n\r\n" + eb;
                        send(fd, er.c_str(), er.size(), 0);
                        close(fd);
                        return;
                    }
                }
            }
            // Phase 6.20 (DEC-s4): the model ADMISSION gate. A workload may
            // declare its model ("model_id" + "model_r"); the binding is the
            // OPENING check — weight_digest over the submitted bytes + r must
            // recompute the registered commitment. No inputs, no binding.
            // Mismatch = rejection with the honest error.
            std::uint64_t bind_model = 0;
            {
                const auto mp = json_member_pos(post_body, "\"model_id\"");   // DEF-425: tolerant
                if (mp != std::string::npos) {
                    bind_model = std::strtoull(post_body.c_str() + mp, nullptr, 10);
                    if (!model_digest_ready) {
                        const std::string eb = "{\"error\":\"model binding requires ingested a/b (the digest rides the submitted bytes)\"}";
                        const std::string er = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: "
                            + std::to_string(eb.size()) + "\r\nConnection: close\r\n\r\n" + eb;
                        send(fd, er.c_str(), er.size(), 0);
                        close(fd);
                        return;
                    }
                    const auto rp = json_member_pos(post_body, "\"model_r\"");   // DEF-425: tolerant
                    const std::uint64_t mrr = (rp != std::string::npos)
                        ? std::strtoull(post_body.c_str() + rp, nullptr, 10) : 0;
                    bool admitted = false;
                    {   std::lock_guard<std::mutex> lk(g_model_mutex);
                        admitted = g_model_registry.workload_admitted(bind_model, model_digest, mrr);
                    }
                    if (!admitted) {
                        const std::string eb = "{\"error\":\"workload REJECTED: opening does not match the registered model\"}";
                        const std::string er = "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: "
                            + std::to_string(eb.size()) + "\r\nConnection: close\r\n\r\n" + eb;
                        send(fd, er.c_str(), er.size(), 0);
                        close(fd);
                        return;
                    }
                }
            }
            // DEF-427 (P1/P2 demand law): the demand-paperwork admission.
            // Optional members: "model_cid" (64-hex, P1), "dataset_cid"
            // (64-hex, P2), "batch_index" (u64, P2). Fail-closed: declared
            // paperwork that does not check out is a 400 with the reason —
            // NO work id is consumed (the mcommit gate's discipline). The
            // checks are pure hash equality over the submitted bytes vs the
            // registries; the settlement site RE-DERIVES everything from the
            // verifier-held bytes (the paperwork is never trusted on its own).
            usefulwork::ContentId demand_model{}, demand_dataset{};
            bool demand_model_on_b = false;           // P19 (DEF-439): "model_side": "b"
            std::uint64_t demand_index = 0;
            bool demand_bound = false, demand_prov = false, demand_declared = false;
            usefuldemand::DemandClass demand_class = usefuldemand::DemandClass::UNBOUND;
            {
                const auto mcp = json_member_str(post_body, "\"model_cid\"");
                const auto dcp = json_member_str(post_body, "\"dataset_cid\"");
                const auto bip = json_member_pos(post_body, "\"batch_index\"");
                demand_declared = (mcp != std::string::npos || dcp != std::string::npos
                                   || bip != std::string::npos);
                const char* demand_err = nullptr;
                auto hex64 = [&](std::size_t p, usefulwork::ContentId& out) -> bool {
                    if (p == std::string::npos) return false;
                    if (p + 64 > post_body.size()) return false;
                    return usefuldemand::cid_from_hex(post_body.c_str() + p, out);
                };
                // P19 (DEF-439): "model_side": "a" (default, the historical law)
                // | "b" — the registered model may ride EITHER operand side
                // (a tokens x dims operand times a dims x dims weight on the
                // b-side); the dataset then rides the OTHER side. Loud member,
                // fail-closed on any other value.
                const auto msp = json_member_str(post_body, "\"model_side\"");
                if (msp != std::string::npos) {
                    if (post_body.compare(msp, 1, "b") == 0) demand_model_on_b = true;
                    else if (post_body.compare(msp, 1, "a") != 0)
                        demand_err = "model_side must be \"a\" or \"b\"";
                }
                std::vector<std::uint8_t> a_le, b_le;
                if (has_in) {
                    a_le.resize(Ain.size() * 32);
                    for (std::size_t k = 0; k < Ain.size(); ++k)
                        fp::fe_to_le_bytes(Ain[k], reinterpret_cast<std::byte*>(a_le.data() + k * 32));
                    b_le.resize(Bin.size() * 32);
                    for (std::size_t k = 0; k < Bin.size(); ++k)
                        fp::fe_to_le_bytes(Bin[k], reinterpret_cast<std::byte*>(b_le.data() + k * 32));
                }
                const std::uint8_t* model_bytes = demand_model_on_b ? b_le.data() : a_le.data();
                const std::size_t model_len = demand_model_on_b ? b_le.size() : a_le.size();
                const std::uint8_t* data_bytes = demand_model_on_b ? a_le.data() : b_le.data();
                const std::size_t data_len = demand_model_on_b ? a_le.size() : b_le.size();
                if (demand_declared && !has_in) {
                    demand_err = "demand paperwork requires ingested a/b (the binding rides the submitted bytes)";
                } else if (!demand_err && mcp != std::string::npos) {
                    if (!hex64(mcp, demand_model)) {
                        demand_err = "model_cid must be 64 hex chars";
                    } else {
                        // P1 binding check over the CANONICAL LE bytes (the
                        // same canonicalization bind_inputs used at ingestion)
                        std::lock_guard<std::mutex> lk(g_demand_mutex);
                        if (!usefuldemand::model_binding_ok(g_demand_models, demand_model, n, model_bytes, model_len))
                            demand_err = "model binding REJECTED: sha256(a) does not match the registered model (unknown model_cid or wrong weights)";
                        else
                            demand_bound = true;
                    }
                }
                if (!demand_err && dcp != std::string::npos) {
                    if (mcp == std::string::npos) {
                        demand_err = "dataset_cid without model_cid: provenance requires the P1 binding first";
                    } else if (!hex64(dcp, demand_dataset)) {
                        demand_err = "dataset_cid must be 64 hex chars";
                    } else if (bip == std::string::npos) {
                        demand_err = "dataset_cid without batch_index: provenance needs the batch index";
                    } else {
                        demand_index = std::strtoull(post_body.c_str() + bip, nullptr, 10);
                        std::lock_guard<std::mutex> lk(g_demand_mutex);
                        if (!usefuldemand::provenance_ok(g_demand_datasets, demand_dataset, demand_index, data_bytes, data_len))
                            demand_err = "provenance REJECTED: sha256(b) does not match the registered dataset batch at that index (unknown dataset_cid, out-of-range index, or wrong batch)";
                        else
                            demand_prov = true;
                    }
                } else if (!demand_err && bip != std::string::npos) {
                    demand_err = "batch_index without dataset_cid: malformed demand paperwork";
                }
                if (demand_err) {
                    const std::string eb = std::string("{\"error\":\"") + demand_err
                        + "\",\"law\":\"DEF-427 demand admission (fail-closed, no work id consumed)\","
                        + "\"ref\":\"docs/ECONOMIC_USEFULNESS_DESIGN.md\"}";
                    const std::string er = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: "
                        + std::to_string(eb.size()) + "\r\nConnection: close\r\n\r\n" + eb;
                    send(fd, er.c_str(), er.size(), 0);
                    close(fd);
                    return;
                }
                demand_class = demand_prov ? usefuldemand::DemandClass::PROVENANCED
                            : (demand_bound ? usefuldemand::DemandClass::MODEL_BOUND
                                            : usefuldemand::DemandClass::UNBOUND);
            }
            // P13 (DEF-429): the SHAPE admission — "rows_m", the declared
            // semantic row count. Under --shape-law exact: 1 <= m <= n and
            // rows [m, n) of the canonical field 'a' must be EXACTLY zero
            // (a smaller m over a full matrix is refused; the settlement site
            // re-derives it). Under the default padded law a declared rows_m
            // is a LOUD 400 — never a silent downgrade (CA-R398).
            bool rows_declared = false;
            unsigned rows_m = 0;
            {
                const auto rmp = json_member_pos(post_body, "\"rows_m\"");
                if (rmp != std::string::npos) {
                    const char* rows_err = nullptr;
                    if (!has_in) {
                        rows_err = "rows_m requires ingested a/b";
                    } else if (g_shape_law != "exact") {
                        rows_err = "rows_m refused: the node runs the padded shape law (boot with --shape-law exact)";
                    } else {
                        rows_m = (unsigned)std::strtoull(post_body.c_str() + rmp, nullptr, 10);
                        if (rows_m == 0 || rows_m > n) {
                            rows_err = "rows_m must be in [1, n]";
                        } else {
                            std::vector<std::uint8_t> a_le(Ain.size() * 32);
                            for (std::size_t k = 0; k < Ain.size(); ++k)
                                fp::fe_to_le_bytes(Ain[k], reinterpret_cast<std::byte*>(a_le.data() + k * 32));
                            if (!usefulchain::zero_rows_ok(a_le.data(), a_le.size(), n, rows_m))
                                rows_err = "zero-row law REJECTED: rows [rows_m, n) of field 'a' are not exactly zero";
                            else
                                rows_declared = true;
                        }
                    }
                    if (rows_err) {
                        const std::string eb = std::string("{\"error\":\"") + rows_err
                            + "\",\"law\":\"DEF-429 shape admission (fail-closed, no work id consumed)\"}";
                        const std::string er = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: "
                            + std::to_string(eb.size()) + "\r\nConnection: close\r\n\r\n" + eb;
                        send(fd, er.c_str(), er.size(), 0);
                        close(fd);
                        return;
                    }
                }
            }
            // P13 (DEF-428): the CHAIN admission — up to TWO declared edges,
            // one per operand side: "chain_a_parent"(64-hex)+"chain_a_op",
            // "chain_b_parent"(64-hex)+"chain_b_op", op in
            // identity|relu|transpose|softmax|layernorm|layernorm_sample|
            // layernorm_sample_affine (P18: the per-sample LayerNorm ops,
            // DEF-435 — the axis law CA-R409 says which axis each op takes).
            // A declared edge MUST re-derive against
            // the verified-artifact commitment registry: unknown parent or
            // commitment mismatch is a hard 400 naming the edge —
            // derive-or-refuse, NEVER a pass (CA-R401). The settlement site
            // re-derives from the verifier-held bytes.
            bool chain_a_declared = false, chain_b_declared = false;
            usefulwork::ContentId chain_a_parent{}, chain_b_parent{};
            usefulchain::ChainOp chain_a_op = usefulchain::ChainOp::IDENTITY,
                                 chain_b_op = usefulchain::ChainOp::IDENTITY;
            {
                const auto cap = json_member_str(post_body, "\"chain_a_parent\"");
                const auto caop = json_member_str(post_body, "\"chain_a_op\"");
                const auto cbp = json_member_str(post_body, "\"chain_b_parent\"");
                const auto cbop = json_member_str(post_body, "\"chain_b_op\"");
                const bool any = (cap != std::string::npos || cbp != std::string::npos
                                  || caop != std::string::npos || cbop != std::string::npos);
                std::string chain_err;
                auto qend = [&](std::size_t p) -> std::size_t {
                    const auto q = post_body.find('"', p);
                    return (q == std::string::npos) ? std::string::npos : q - p;
                };
                auto parse_edge = [&](std::size_t pp, std::size_t op,
                                      usefulwork::ContentId& parent,
                                      usefulchain::ChainOp& opv) -> bool {
                    if (pp == std::string::npos || op == std::string::npos) return false;
                    if (pp + 64 > post_body.size()) return false;
                    if (!usefuldemand::cid_from_hex(post_body.c_str() + pp, parent)) return false;
                    return usefulchain::chain_op_from_name(post_body.c_str() + op, qend(op), opv);
                };
                if (any && !has_in) {
                    chain_err = "chain edges require ingested a/b";
                } else {
                    if (caop != std::string::npos && cap == std::string::npos)
                        chain_err = "chain_a_op without chain_a_parent";
                    if (chain_err.empty() && cbop != std::string::npos && cbp == std::string::npos)
                        chain_err = "chain_b_op without chain_b_parent";
                    if (chain_err.empty() && cap != std::string::npos) {
                        if (!parse_edge(cap, caop, chain_a_parent, chain_a_op)) {
                            chain_err = "chain_a edge malformed (parent must be 64 hex; op must be identity|relu|transpose|softmax|layernorm|layernorm_sample|layernorm_sample_affine|gelu_tanh|rmsnorm_affine|rmsnorm_sample_affine|rope|rope_transpose|attn_softmax";
                        } else {
                            std::vector<std::uint8_t> a_le(Ain.size() * 32);
                            for (std::size_t k = 0; k < Ain.size(); ++k)
                                fp::fe_to_le_bytes(Ain[k], reinterpret_cast<std::byte*>(a_le.data() + k * 32));
                            std::lock_guard<std::mutex> lk(g_chain_mutex);
                            const usefulchain::ChainRegistryView cv{g_chain_commits, g_chain_epochs,
                                                                    g_chain_epoch, g_chain_retention_epochs};
                            const auto st = usefulchain::edge_check(cv, chain_a_parent, chain_a_op, n,
                                                                    a_le.data(), a_le.size());
                            if (st != usefulchain::EdgeStatus::OK)
                                chain_err = std::string("chain_a edge REJECTED: field 'a' does not re-derive as op(parent's verified result) [") + usefulchain::edge_status_name(st) + "]";
                            else
                                chain_a_declared = true;
                        }
                    }
                    if (chain_err.empty() && cbp != std::string::npos) {
                        if (!parse_edge(cbp, cbop, chain_b_parent, chain_b_op)) {
                            chain_err = "chain_b edge malformed (parent must be 64 hex; op must be identity|relu|transpose|softmax|layernorm|layernorm_sample|layernorm_sample_affine|gelu_tanh|rmsnorm_affine|rmsnorm_sample_affine|rope|rope_transpose|attn_softmax";
                        } else {
                            std::vector<std::uint8_t> b_le(Bin.size() * 32);
                            for (std::size_t k = 0; k < Bin.size(); ++k)
                                fp::fe_to_le_bytes(Bin[k], reinterpret_cast<std::byte*>(b_le.data() + k * 32));
                            std::lock_guard<std::mutex> lk(g_chain_mutex);
                            const usefulchain::ChainRegistryView cv{g_chain_commits, g_chain_epochs,
                                                                    g_chain_epoch, g_chain_retention_epochs};
                            const auto st = usefulchain::edge_check(cv, chain_b_parent, chain_b_op, n,
                                                                    b_le.data(), b_le.size());
                            if (st != usefulchain::EdgeStatus::OK)
                                chain_err = std::string("chain_b edge REJECTED: field 'b' does not re-derive as op(parent's verified result) [") + usefulchain::edge_status_name(st) + "]";
                            else
                                chain_b_declared = true;
                        }
                    }
                }
                if (!chain_err.empty()) {
                    const std::string eb = std::string("{\"error\":\"") + chain_err
                        + "\",\"law\":\"DEF-428 chain admission (derive-or-refuse; fail-closed, no work id consumed)\"," 
                          "\"ref\":\"docs/PROTOCOL_REVIEW_PACKET.md\"}";
                    const std::string er = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: "
                        + std::to_string(eb.size()) + "\r\nConnection: close\r\n\r\n" + eb;
                    send(fd, er.c_str(), er.size(), 0);
                    close(fd);
                    return;
                }
            }
            // P16 (the review's queue-admission note): the work id is
            // allocated ONLY after the claim is admitted (inside the queue
            // lock below) — the v1 flow allocated the id at the top, so a
            // queue-full 429 left a gap in the id space while claiming "no
            // work id consumed"; the law's words and the counter now agree.
            // DEF-426: the duplicate-work GATE — ingested content is checked
            // against the canonical content registry (already SETTLED) and
            // the live queue (IN-FLIGHT) BEFORE the work is queued. A
            // duplicate is a 409 with the identity named: the node does not
            // re-run a computation whose exact inputs it already holds (the
            // result would be byte-identical, so re-running creates no new
            // useful work). This gate saves the compute; the settlement
            // law (usefulwork.hpp (e)) saves the ledger — the authoritative
            // second copy, in case a twin slipped in before this check.
            if (has_in) {
                const auto gate_cid = usefulwork::content_identity(n, ic);
                const char* dup = nullptr;
                std::uint64_t dup_wid = 0;
                usefulwork::ContentId gate_cid_v2{};
                {
                    std::lock_guard<std::mutex> lk(g_work_mutex);
                    // DEF-427: a bound claim ALWAYS carries its v2 identity —
                    // whichever dup law fires names it (the identity exists for
                    // the submission, not merely for the settled registry)
                    if (demand_bound)
                        gate_cid_v2 = usefuldemand::content_identity_v2(n, ic, demand_model);
                    auto sit = g_content_settled.find(gate_cid);
                    if (sit != g_content_settled.end()) {
                        // P19 (DEF-441): a settled-elsewhere mark names itself
                        dup = (sit->second == CONTENT_REMOTE)
                            ? "duplicate_work: content already settled on a peer (decree-law content)" : 
                              "duplicate_work: content already settled";
                        dup_wid = (sit->second == CONTENT_REMOTE) ? 0 : sit->second;
                    } else if (demand_bound) {
                        // DEF-427: the model-bound identity settles once too —
                        // the same (n,A,B,MODEL) bytes are ONE computation no
                        // matter which dataset claims them (dataset_cid is
                        // deliberately NOT in the identity).
                        auto s2 = g_content_settled_v2.find(gate_cid_v2);
                        if (s2 != g_content_settled_v2.end()) {
                            dup = "duplicate_work: model-bound content already settled (v2 identity)";
                            dup_wid = s2->second;
                        }
                    }
                    if (!dup) {
                        if (const WorkItem* infl = inflight_duplicate(n, ic)) {
                            dup = "duplicate_inflight: identical content already queued";
                            dup_wid = infl->id;
                        }
                    }
                }
                if (dup) {
                    char ch[65] = {};
                    for (int k = 0; k < 32; ++k) std::snprintf(ch + k*2, 3, "%02x", gate_cid[k]);
                    std::string eb = std::string("{\"error\":\"") + dup
                        + "\",\"content_identity\":\"" + ch
                        + "\",\"first_work_id\":" + std::to_string(dup_wid)
                        + ",\"content_law\":\"sha256('HSMA/POUW/WORK-CONTENT/v1'||le32(n)||ic)\"";
                    if (demand_bound) {
                        char v2h[65];
                        usefuldemand::cid_to_hex(gate_cid_v2, v2h);
                        eb += std::string(",\"content_identity_v2\":\"") + v2h + "\""
                            + ",\"content_law_v2\":\"sha256('HSMA/POUW/WORK-CONTENT/v2'||le32(n)||ic||model_cid)\"";
                    }
                    eb += ",\"note\":\"the same (n,A,B) is ONE computation; re-fetch /result for the same answer, submit different inputs for new credit (DEF-426/DEF-427)\"}";
                    const std::string er = "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: "
                        + std::to_string(eb.size()) + "\r\nConnection: close\r\n\r\n" + eb;
                    send(fd, er.c_str(), er.size(), 0);
                    close(fd);
                    return;
                }
            }
            // P14 (CA-R405): the EXTERNAL-PROOF ingestion. "c" + "proof" are
            // the WORKER's delivered result (n*n canonical LE hex) and its
            // serialized GemmProofV2 (proofserde v1 hex). The laws:
            //   - recompute node + c/proof present  -> loud 400 (a mode is a
            //     boot decision, never a per-claim downgrade — CA-R398).
            //   - external node + fields missing    -> loud 400 fail-closed
            //     (the node MUST NOT fall back to its own n^3 recompute —
            //     that would silently re-fuse the verifier into a worker).
            //   - either field alone                -> loud 400 malformed.
            //   - c must parse as n*n canonical field elements (DEC-105:
            //     malleability closed at parse, the same law as a/b).
            // The PROOF is parsed at the tick (fail-closed FAILED on any
            // malformed/verification failure); ingestion only carries bytes.
            bool ext_declared = false;
            std::vector<fp::fe> Cin;
            std::vector<std::uint8_t> proofblob;
            {
                auto cp = json_member_str(post_body, "\"c\"");
                auto pp2 = json_member_str(post_body, "\"proof\"");
                const bool c_hex = (cp != std::string::npos), proof_hex = (pp2 != std::string::npos);
                const bool c_by_file = json_member_pos(post_body, "\"c_file\"") != std::string::npos;
                const bool proof_by_file = json_member_pos(post_body, "\"proof_file\"") != std::string::npos;
                const bool c_present = c_hex || c_by_file;
                const bool p_present = proof_hex || proof_by_file;
                if (c_present || p_present) {
                    auto reject = [&](const std::string& why) {
                        const std::string eb = std::string("{\"error\":\"") + why
                            + "\",\"law\":\"CA-R405 external-proof admission (fail-closed, no work id consumed)\","
                              "\"verify_mode\":\"" + g_verify_mode + "\"}";
                        const std::string er = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: "
                            + std::to_string(eb.size()) + "\r\nConnection: close\r\n\r\n" + eb;
                        send(fd, er.c_str(), er.size(), 0);
                        close(fd);
                    };
                    if ((c_hex && c_by_file) || (proof_hex && proof_by_file)) {
                        reject("ambiguous delivery: a member rides either hex (\"c\"/\"proof\") or a file (\"c_file\"/\"proof_file\"), never both (DEF-465)");
                        return;
                    }
                    if (c_present != p_present) {
                        reject("external proof malformed: \"c\" and \"proof\" must be submitted together");
                        return;
                    }
                    if (g_verify_mode != "external-proof") {
                        reject("this node runs --verify-mode recompute: \"c\"/\"proof\" are refused (the node computes, proves and verifies its own work; boot with --verify-mode external-proof for the worker/verifier split)");
                        return;
                    }
                    // hex -> bytes (the same tolerant reader the a/b path uses)
                    auto hexbytes2 = [](const std::string& t, std::size_t start) -> std::vector<std::uint8_t> {
                        std::vector<std::uint8_t> out;
                        std::size_t i = start;
                        auto hx = [](char c) -> int {
                            if (c >= '0' && c <= '9') return c - '0';
                            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                            return -1; };
                        while (i + 1 < t.size() && t[i] != '"') {
                            const int hi = hx(t[i]), lo = hx(t[i + 1]);
                            if (hi < 0 || lo < 0) { out.clear(); return out; }
                            out.push_back((std::uint8_t)((hi << 4) | lo));
                            i += 2;
                        }
                        return out;
                    };
                    const std::size_t need = (std::size_t)n * n * 32;
                    auto craw = c_by_file ? std::vector<std::uint8_t>{} : hexbytes2(post_body, cp);
                    proofblob = proof_by_file ? std::vector<std::uint8_t>{} : hexbytes2(post_body, pp2);
                    {   std::string why; std::vector<std::uint8_t> fc, fp_;
                        if (!read_claim_file(post_body, "c_file", fc, why, need) ||
                            !read_claim_file(post_body, "proof_file", fp_, why, (std::size_t)1 << 20)) { reject(why); return; }
                        if (!fc.empty()) craw = fc;
                        if (!fp_.empty()) proofblob = fp_;
                    }
                    // DEF-432: the WIRE-SIZE admission law — the legal proof
                    // size is a pure function of the shape (the parser's
                    // exact-length check enforces it structurally); this
                    // generous 1 MiB ingestion cap is defense in depth so an
                    // oversized blob never even reaches the parser.
                    if (proofblob.size() > (std::size_t)1 << 20) {
                        reject("external proof REFUSED: the proof blob exceeds the 1 MiB admission cap (DEF-432)");
                        return;
                    }
                    if (craw.size() != need || proofblob.empty()) {
                        reject("external proof malformed: \"c\" must be hex of n*n canonical 32-byte field elements and \"proof\" must be non-empty");
                        return;
                    }
                    Cin.resize((std::size_t)n * n);
                    for (std::size_t k = 0; k < Cin.size(); ++k) {
                        const auto rr = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(craw.data() + k * 32));
                        if (!rr.ok) {
                            reject("external proof malformed: \"c\" carries a non-canonical field element");
                            return;
                        }
                        Cin[k] = rr.value;
                    }
                    ext_declared = true;
                } else if (g_verify_mode == "external-proof") {
                    const std::string eb = "{\"error\":\"this node runs --verify-mode external-proof: a claim must carry the worker's 'c' result and its 'proof' (the node does not recompute the GEMM)\",\"law\":\"CA-R405 external-proof admission (fail-closed, no work id consumed)\"}";
                    const std::string er = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: "
                        + std::to_string(eb.size()) + "\r\nConnection: close\r\n\r\n" + eb;
                    send(fd, er.c_str(), er.size(), 0);
                    close(fd);
                    return;
                }
            }
            std::uint64_t wid = 0;   // P16: allocated INSIDE the lock, only on admission
            {
                std::lock_guard<std::mutex> lk(g_work_mutex);
                // P15 (DEF-432): the queue-admission bound — checked INSIDE
                // the queue lock so the count and the push are atomic. At
                // cap: a loud 429 named QUEUE_FULL, and NO work id is
                // consumed — the id is allocated BELOW, only after the
                // admission succeeded (the P16 review note: v1's early
                // allocation left id-space gaps while claiming "no id
                // consumed"; words and counter now agree).
                if (g_queue_cap != 0) {
                    std::size_t queued = 0;
                    for (const auto& q : g_work_queue)
                        if (q.status == WorkStatus::QUEUED) ++queued;
                    if (queued >= (std::size_t)g_queue_cap) {
                        const std::string eb = std::string("{\"error\":\"QUEUE_FULL: the node's admitted backlog (")
                            + std::to_string(queued) + " QUEUED claims) is at --queue-cap "
                            + std::to_string(g_queue_cap) + " — retry after the queue drains\","
                              "\"law\":\"DEF-432 queue admission (loud, bounded, no work consumed)\","
                              "\"queue_cap\":" + std::to_string(g_queue_cap) + "}";
                        const std::string er = "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nRetry-After: 30\r\nContent-Length: "
                            + std::to_string(eb.size()) + "\r\nConnection: close\r\n\r\n" + eb;
                        send(fd, er.c_str(), er.size(), 0);
                        close(fd);
                        return;
                    }
                }
                wid = g_next_work_id.fetch_add(1);   // admitted: the id is consumed HERE
                g_work_queue.push_back({wid, (std::uint64_t)n, WorkStatus::QUEUED,
                (std::uint64_t)time(nullptr), 0, false,
                has_in, std::move(Ain), std::move(Bin), tag_a, tag_b});
                if (has_in) g_work_queue.back().ic = ic;
                if (bind_model != 0) g_work_queue.back().model_id = bind_model;
                // DEF-427: the demand paperwork rides the work record; the
                // settlement site re-derives the class from the bytes.
                g_work_queue.back().demand_declared = demand_declared;
                g_work_queue.back().demand_model_cid = demand_model;
                g_work_queue.back().demand_model_side_b = demand_model_on_b;
                g_work_queue.back().demand_dataset_cid = demand_dataset;
                g_work_queue.back().demand_batch_index = demand_index;
                g_work_queue.back().demand_class = demand_class;
                // P13: the chain edges + shape declaration ride the work
                // record; the settlement site re-derives them from the bytes.
                g_work_queue.back().chain_a_declared = chain_a_declared;
                g_work_queue.back().chain_b_declared = chain_b_declared;
                g_work_queue.back().chain_a_parent = chain_a_parent;
                g_work_queue.back().chain_b_parent = chain_b_parent;
                g_work_queue.back().chain_a_op = chain_a_op;
                g_work_queue.back().chain_b_op = chain_b_op;
                g_work_queue.back().rows_declared = rows_declared;
                g_work_queue.back().rows_m = rows_m;
                // P14 (CA-R405): the delivered result + proof ride the record;
                // the tick verifies them (never recomputes under this mode).
                g_work_queue.back().ext_proof = ext_declared;
                if (ext_declared) {
                    g_work_queue.back().C_in = std::move(Cin);
                    g_work_queue.back().proof_blob = std::move(proofblob);
                }
            }
            char wbuf[128];
            snprintf(wbuf, sizeof(wbuf),
                "{\"work_id\":%llu,\"status\":\"queued\",\"n\":%u}",
                (unsigned long long)wid, n);
            body = wbuf;
            if (n > 64 && !pouw::gpu_available()) {
                // s3: the mint came through the testnet CPU-fold band — say so
                body = body.substr(0, body.size() - 1)
                     + ",\"backend\":\"cpu-fold-band (HSMA_TESTNET_CPU_FOLD; testnet receipt only)\"}";
            }
            if (has_in) {
                // DEF-424 (post-7522f02 external audit + the Dec-2026 PoUW
                // experiment receipts): the response carried the TIER LABEL
                // in the field named "commitment" and the INPUT COMMITMENT
                // hex in the field named "verification" — a field swap every
                // external client had to detect and work around. The contract
                // is now EXACT: "tier" = the fleet/anchor label, "commitment"
                // = SHA256(le(A)||le(B)) hex (the same value /claim_inputs
                // binds), and NO "verification" field at queue time — nothing
                // is verified yet, a queued claim must not pretend otherwise.
                // The cpu-fold backend label rides the SAME object now (the
                // old suffix was overwritten when data was ingested — the
                // label loss the 65x65 receipts show).
                // P23 (DEF-464): above the measured 256 rung the label names the raised band
                const std::string tier_raised = "cpu-fold-band above 256 (--claim-n-max " + std::to_string(g_claim_n_max) + "; testnet receipt only)";
                const char* tier = (n <= 64) ? "fleet" : (n > 256 ? tier_raised.c_str() : "anchor-only (verify cost 9.8s at 256)");
                const bool cpu_band = (n > 64 && !pouw::gpu_available());
                char tb[512];
                std::snprintf(tb, sizeof(tb),
                    "{\"work_id\":%llu,\"status\":\"queued\",\"n\":%u,\"ingested\":true,"
                    "\"tag_a\":\"%016llx\",\"tag_b\":\"%016llx\",\"tier\":\"%s\","
                    "\"commitment\":\"%s\",\"commitment_law\":\"sha256(le(A)||le(B))\"%s}",
                    (unsigned long long)wid, n, (unsigned long long)tag_a, (unsigned long long)tag_b, tier,
                    [&]{ char h[65] = {}; for (int k = 0; k < 32; ++k) std::snprintf(h + k*2, 3, "%02x", ic[k]); return std::string(h); }().c_str(),
                    cpu_band ? ",\"backend\":\"cpu-fold-band (HSMA_TESTNET_CPU_FOLD; testnet receipt only)\"" : "");
                body = tb;
                // DEF-427: the demand classification rides the receipt — a 0-credit
                // usefulness outcome must be OBSERVABLE at submission, not
                // discovered at settlement.
                {
                    std::string ds = std::string(",\"demand_class\":\"")
                        + usefuldemand::demand_class_name(demand_class) + "\"";
                    const bool eligible = (g_demand_policy != "strict"
                                           || demand_class == usefuldemand::DemandClass::PROVENANCED);
                    ds += std::string(",\"useful_work_eligible\":") + (eligible ? "true" : "false")
                        + std::string(",\"demand_policy\":\"") + g_demand_policy + "\"";
                    if (demand_bound) {
                        char v2h[65];
                        usefuldemand::cid_to_hex(usefuldemand::content_identity_v2(n, ic, demand_model), v2h);
                        ds += std::string(",\"content_identity_v2\":\"") + v2h + "\"";
                    }
                    // P13: the declared chain/shape facts ride the receipt —
                    // a submission's semantic intent is observable at the door.
                    if (rows_declared) {
                        char rb[160];
                        std::snprintf(rb, sizeof(rb),
                            ",\"rows_m\":%u,\"semantic_macs\":%llu,\"shape_law\":\"%s\"",
                            rows_m, (unsigned long long)usefulchain::semantic_macs(rows_m, n),
                            g_shape_law.c_str());
                        ds += rb;
                    }
                    if (chain_a_declared || chain_b_declared) {
                        std::string cs = std::string(",\"chain_edges\":[");
                        bool first = true;
                        auto edge_name = [&](bool a_side) {
                            char eh[96];
                            std::snprintf(eh, sizeof(eh), "{\"side\":\"%s\",\"op\":\"%s\",\"parent_bound\":true}",
                                a_side ? "a" : "b",
                                usefulchain::chain_op_name(a_side ? chain_a_op : chain_b_op));
                            if (!first) cs += ",";
                            cs += eh;
                            first = false;
                        };
                        if (chain_a_declared) edge_name(true);
                        if (chain_b_declared) edge_name(false);
                        cs += "]";
                        ds += cs;
                    }
                    ds += ",\"demand_law\":\"DEF-427 (P1/P2; docs/ECONOMIC_USEFULNESS_DESIGN.md)\"}";
                    body = body.substr(0, body.size() - 1) + ds;
                }
            }
            content_type = "application/json";
    } else if (method == "POST" && path == "/register_model") {
        // Phase 6.20 (DEC-s4): the REAL registry. The pre-s4 route fabricated
        // a commitment and forgot it (the owned defect). Now: the commitment
        // lands in the live Registry, the opening (digest, r) is kept for the
        // dev-model admission path, and duplicates are REJECTED by the class.
        // DEF-427 (P1): when the body carries {"n":..., "weights":a_hex}
        // instead, the CONTENT-ADDRESSED registry is used:
        //   model_cid = SHA256("HSMA/POUW/MODEL/v1" || le32(n) || a_bytes)
        // Registration is IDEMPOTENT on content (the same weights ARE the
        // same model — re-registration returns the same cid). Honest scope:
        // registration is Sybil-open (anyone can register anything) — the
        // commitment proves the weights bytes exist and are bound to the cid,
        // NOT that the model is real or demanded (design doc §3).
        const auto wpos = json_member_str(post_body, "\"weights\"");
        const auto wnp = json_member_pos(post_body, "\"n\"");
        // P23 (DEF-465): "weights_file" names a RAW canonical-LE file inside
        // --large-claim-dir (the same delivery law as a_file/b_file): the
        // 10,000 x 10,000 target model is 3.2 GB — it can never ride JSON hex.
        const bool w_by_file = json_member_pos(post_body, "\"weights_file\"") != std::string::npos;
        if (wpos != std::string::npos && w_by_file) {
            const std::string eb = "{\"error\":\"ambiguous registration: weights ride either hex (\"weights\") or a file (\"weights_file\"), never both\",\"law\":\"DEF-465 large-claim delivery (fail-closed)\"}";
            const std::string er = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: "
                + std::to_string(eb.size()) + "\r\nConnection: close\r\n\r\n" + eb;
            send(fd, er.c_str(), er.size(), 0);
            close(fd);
            return;
        } else if (wpos != std::string::npos || w_by_file) {
            // P18: a refused registration is a REAL 400 (the v1 path returned
            // the error body with a 200 — the "lying receipt" class the
            // dataset path already fixed; CA-R398: no silent status quo)
            auto model_400 = [&](const char* msg, const char* law) {
                const std::string eb = std::string("{\"error\":\"") + msg + "\",\"law\":\"" + law + "\"}";
                const std::string er = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: "
                    + std::to_string(eb.size()) + "\r\nConnection: close\r\n\r\n" + eb;
                send(fd, er.c_str(), er.size(), 0);
                close(fd);
            };
            if (wnp == std::string::npos) {
                model_400("weights registration needs n (the layer shape binds the identity)", "DEF-427 model registration (fail-closed)");
                return;
            } else {
                const unsigned wn = (unsigned)std::atoi(post_body.c_str() + wnp);
                if (wn == 0 || wn > g_claim_n_max) {
                    model_400("n out of range: 1 <= n <= --claim-n-max (default 256)", "DEF-427 model registration (fail-closed)");
                    return;
                } else if (w_by_file) {
                    std::string why; std::vector<std::uint8_t> wraw;
                    if (!read_claim_file(post_body, "weights_file", wraw, why, (std::size_t)wn * wn * 32)) {
                        model_400(why.c_str(), "DEF-465 large-claim delivery (fail-closed)");
                        return;
                    }
                    if (wraw.size() != (std::size_t)wn * wn * 32) {
                        model_400("weights_file must hold n*n canonical 32-byte field elements (raw LE)", "DEF-427 model registration (fail-closed)");
                        return;
                    }
                    // canonical check (DEC-105): the bytes ARE the model — refuse >= p
                    for (std::size_t k = 0; k < wraw.size() / 32; ++k) {
                        if (!fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(wraw.data() + k * 32)).ok) {
                            model_400("weights_file carries a non-canonical field element (DEC-105)", "DEF-427 model registration (fail-closed)");
                            return;
                        }
                    }
                    const auto mcid = usefuldemand::model_identity(wn, wraw.data(), wraw.size());
                    std::array<std::uint8_t, 32> whash{};
                    digest::sha256(wraw.data(), wraw.size(), whash.data());
                    bool fresh = false;
                    {   std::lock_guard<std::mutex> lk(g_demand_mutex);
                        fresh = g_demand_models.find(mcid) == g_demand_models.end();
                        if (fresh) g_demand_models[mcid] = usefuldemand::RegisteredModel{wn, whash, {}, {}};
                    }
                    char mh[65], nh[65];
                    usefuldemand::cid_to_hex(mcid, mh);
                    for (int k = 0; k < 32; ++k) std::snprintf(nh + k*2, 3, "%02x", whash[k]);
                    char rbuf[1400];
                    std::snprintf(rbuf, sizeof(rbuf),
                        "{\"model_cid\":\"%s\",\"weights_sha256\":\"%s\",\"n\":%u,"
                        "\"registered\":true,\"fresh\":%s,\"affine\":false,\"delivery\":\"weights_file\","
                        "\"law\":\"sha256('HSMA/POUW/MODEL/v1'||le32(n)||a_bytes) (DEF-427 P1; file delivery DEF-465)\","
                        "\"honest_scope\":\"proves the weights bytes are bound to this cid; does NOT prove the model is real, trained, demanded, or that the registrar is accountable (Sybil-open until the P1.5 identity/bond step)\"}",
                        mh, nh, wn, fresh ? "true" : "false");
                    body = rbuf;
                    content_type = "application/json";
                } else {
                    auto hexbytes = [](const std::string& t, std::size_t start) -> std::vector<std::uint8_t> {
                        std::vector<std::uint8_t> out;
                        std::size_t i = start;
                        auto hx = [](char c) -> int {
                            if (c >= '0' && c <= '9') return c - '0';
                            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                            return -1; };
                        while (i + 1 < t.size() && t[i] != '"') {
                            const int hi = hx(t[i]), lo = hx(t[i + 1]);
                            if (hi < 0 || lo < 0) { out.clear(); return out; }
                            out.push_back((std::uint8_t)((hi << 4) | lo));
                            i += 2;
                        }
                        return out;
                    };
                    auto wraw = hexbytes(post_body, wpos);
                    const std::size_t need = (std::size_t)wn * wn * 32;
                    if (wraw.size() != need) {
                        model_400("weights must be hex of n*n canonical 32-byte field elements", "DEF-427 model registration (fail-closed)");
                        return;
                    } else {
                        // P18 (DEF-435): optional "gamma"/"beta" — the model's
                        // LayerNorm affine parameters (n canonical signed
                        // field elements each). Both or neither (a lone one
                        // is a loud 400). Present -> the VERSIONED v2 model
                        // cid binds them; absent -> the v1 law, unchanged.
                        const auto gpos = json_member_str(post_body, "\"gamma\"");
                        const auto bpos = json_member_str(post_body, "\"beta\"");
                        const bool g_has = (gpos != std::string::npos), b_has = (bpos != std::string::npos);
                        std::vector<std::int64_t> gamma, beta;
                        const char* aff_err = nullptr;
                        if (g_has != b_has) {
                            aff_err = "affine LayerNorm parameters: gamma and beta must be registered TOGETHER (or neither)";
                        } else if (g_has) {
                            auto graw = hexbytes(post_body, gpos);
                            auto braw = hexbytes(post_body, bpos);
                            const std::size_t pneed = (std::size_t)wn * 32;
                            if (graw.size() != pneed || braw.size() != pneed) {
                                aff_err = "gamma/beta must each be hex of n canonical 32-byte field elements (signed)";
                            } else if (!usefuldemand::parse_signed_params(graw, wn, gamma)
                                       || !usefuldemand::parse_signed_params(braw, wn, beta)) {
                                aff_err = "gamma/beta contain a non-canonical element or an out-of-range value (DEC-105)";
                            } else {
                                for (unsigned k = 0; k < wn && !aff_err; ++k)
                                    if (!usefuldemand::affine_domain_ok(gamma[k], beta[k]))
                                        aff_err = "affine parameter outside the certified domain: |gamma| <= 2^18, |beta| < 2^26 (DEF-435)";
                            }
                        }
                        if (aff_err) {
                            model_400(aff_err, "DEF-435 model registration (fail-closed)");
                            return;
                        } else {
                        const auto mcid = g_has
                            ? usefuldemand::model_identity_v2(wn, wraw.data(), wraw.size(),
                                                              hexbytes(post_body, gpos).data(), (std::size_t)wn * 32,
                                                              hexbytes(post_body, bpos).data(), (std::size_t)wn * 32)
                            : usefuldemand::model_identity(wn, wraw.data(), wraw.size());
                        std::array<std::uint8_t, 32> whash{};
                        digest::sha256(wraw.data(), wraw.size(), whash.data());
                        bool fresh = false;
                        {   std::lock_guard<std::mutex> lk(g_demand_mutex);
                            fresh = g_demand_models.find(mcid) == g_demand_models.end();
                            if (fresh) g_demand_models[mcid] = usefuldemand::RegisteredModel{wn, whash, gamma, beta};
                        }
                        char mh[65], nh[65];
                        usefuldemand::cid_to_hex(mcid, mh);
                        for (int k = 0; k < 32; ++k) std::snprintf(nh + k*2, 3, "%02x", whash[k]);
                        char rbuf[1400];
                        std::snprintf(rbuf, sizeof(rbuf),
                            "{\"model_cid\":\"%s\",\"weights_sha256\":\"%s\",\"n\":%u,"
                            "\"registered\":true,\"fresh\":%s,\"affine\":%s,"
                            "\"law\":\"%s\","
                            "\"honest_scope\":\"proves the weights bytes (and, when present, the gamma/beta bytes) are bound to this cid; does NOT prove the model is real, trained, demanded, or that the registrar is accountable (Sybil-open until the P1.5 identity/bond step)\"}",
                            mh, nh, wn, fresh ? "true" : "false", g_has ? "true" : "false",
                            g_has ? "sha256('HSMA/POUW/MODEL/v2'||le32(n)||a_bytes||gamma_bytes||beta_bytes) (DEF-435 affine LayerNorm parameters ride the model commitment)"
                                  : "sha256('HSMA/POUW/MODEL/v1'||le32(n)||a_bytes) (DEF-427 P1)");
                        body = rbuf;
                        content_type = "application/json";
                        }
                    }
                }
            }
        } else if (json_member_pos(post_body, "\"model_id\"") != std::string::npos) {
        // (the legacy u64 dev path — kept for the Phase 6.20 admission
        // route; the DEF-425-tolerant model_id lookup is unchanged)
        const auto idp = json_member_pos(post_body, "\"model_id\"");   // DEF-425: tolerant
        if (idp == std::string::npos) {
            body = "{\"error\":\"missing model_id\"}";
            content_type = "application/json";
        } else {
            std::uint64_t mid = std::strtoull(post_body.c_str() + idp, nullptr, 10);
            std::uint8_t w[64]; for (int i = 0; i < 64; ++i) w[i] = std::uint8_t(mid + i);
            const auto D = pouw::mcommit::weight_digest(w, 64);
            const std::uint64_t rr = mid * 31 + 7;
            const auto Cm = pouw::mcommit::commit(D, rr);
            bool ok = false;
            {   std::lock_guard<std::mutex> lk(g_model_mutex);
                ok = g_model_registry.register_model(mid, Cm);
                if (ok) g_model_openings[mid] = {D, rr};
            }
            char tmp[192];
            if (ok) {
                std::snprintf(tmp, sizeof(tmp),
                    "{\"model_id\":%llu,\"registered\":true,\"C\":\"%s\",\"note\":\"admission: submit_gemm with model_id+model_r\"}",
                    (unsigned long long)mid, pouw::mcommit::to_hex(Cm.C).c_str());
            } else {
                std::snprintf(tmp, sizeof(tmp),
                    "{\"model_id\":%llu,\"registered\":false,\"error\":\"already registered\"}",
                    (unsigned long long)mid);
            }
            body = tmp;
            content_type = "application/json";
        }
        } else {
            body = "{\"error\":\"register with {\\\"model_id\\\":N} (the Phase-6.20 dev path) or {\\\"n\\\":N,\\\"weights\\\":a_hex} (the DEF-427 content-addressed P1 path)\"}";
            content_type = "application/json";
        }
    } else if (method == "POST" && path == "/register_dataset") {
        // DEF-427 (P2): the dataset commitment registry.
        //   dataset_cid = SHA256("HSMA/POUW/DATASET/v1" || le32(n) || le64(count) || concat(batch_cid))
        //   batch_cid  = SHA256("HSMA/POUW/BATCH/v1" || b_bytes)
        // Registration law (fail-closed 400s): count >= 1, every batch n*n
        // canonical field elements, and every batch commitment DISTINCT —
        // duplicate batches would let identical input bytes buy fresh
        // provenance at multiple indices (the index-replay hole).
        // Honest scope: proves the inputs are bound to a committed list; does
        // NOT prove the list is valuable demand (a Sybil can register a
        // garbage dataset — P3's problem, design doc §4).
        const auto dnp = json_member_pos(post_body, "\"n\"");
        const auto bpos = json_member_pos(post_body, "\"batches\"");   // an ARRAY — position scan, not the string-value helper
        // P23 (DEF-465): "batch_files": ["name.bin", ...] — RAW canonical-LE
        // files inside --large-claim-dir, one per batch (the file-delivery law).
        const auto bfpos = json_member_pos(post_body, "\"batch_files\"");
        if (bfpos != std::string::npos && bpos != std::string::npos) {
            const std::string eb = "{\"error\":\"ambiguous registration: batches ride either hex (\"batches\") or files (\"batch_files\"), never both\",\"law\":\"DEF-465 large-claim delivery (fail-closed)\"}";
            const std::string er = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: "
                + std::to_string(eb.size()) + "\r\nConnection: close\r\n\r\n" + eb;
            send(fd, er.c_str(), er.size(), 0);
            close(fd);
            return;
        }
        if (bfpos != std::string::npos && dnp == std::string::npos) {
            body = "{\"error\":\"register with {\\\"n\\\":N,\\\"batch_files\\\":[name,...]}\"}";
            content_type = "application/json";
        } else if (bfpos != std::string::npos) {
            const unsigned dn = (unsigned)std::atoi(post_body.c_str() + dnp);
            if (dn == 0 || dn > g_claim_n_max) {
                body = "{\"error\":\"n out of range: 1 <= n <= --claim-n-max (default 256)\"}";
                content_type = "application/json";
            } else {
                // the plain names inside the array (each a JSON string)
                std::vector<std::string> names;
                {   std::size_t i = bfpos;
                    while (i + 1 < post_body.size() && post_body[i] != '[') ++i;
                    ++i;
                    while (i < post_body.size() && post_body[i] != ']') {
                        if (post_body[i] == '"') {
                            const std::size_t j = post_body.find('"', i + 1);
                            if (j == std::string::npos) break;
                            names.push_back(post_body.substr(i + 1, j - i - 1));
                            i = j + 1;
                        } else ++i;
                    }
                }
                const char* derr = nullptr;
                if (names.empty()) derr = "batch_files must be a non-empty array of plain file names";
                if (!derr && names.size() > 4096) derr = "too many batches (cap 4096 per dataset)";
                std::vector<usefulwork::ContentId> bcids;
                if (!derr) {
                    for (const auto& nm : names) {
                        std::vector<std::uint8_t> rb;
                        std::string why;
                        // the file reader takes the body; build a tiny body carrying this one name
                        const std::string one = "{\"batch_file\":\"" + nm + "\"}";
                        if (!read_claim_file(one, "batch_file", rb, why, (std::size_t)dn * dn * 32)) { derr = "batch_files: a name is not a plain file name, exceeds byte bound, or --large-claim-dir is not set"; break; }
                        if (rb.size() != (std::size_t)dn * dn * 32) { derr = "each batch file must hold n*n canonical 32-byte field elements (raw LE)"; break; }
                        for (std::size_t k = 0; k < rb.size() / 32; ++k)
                            if (!fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(rb.data() + k * 32)).ok) { derr = "a batch file carries a non-canonical field element (DEC-105)"; break; }
                        if (derr) break;
                        bcids.push_back(usefuldemand::batch_commitment(rb.data(), rb.size()));
                    }
                    if (!derr && !usefuldemand::dataset_law_ok(bcids))
                        derr = "dataset registration REJECTED: duplicate batch commitments (the index-replay hole — each batch must be distinct)";
                }
                if (derr) {
                    const std::string eb = std::string("{\"error\":\"") + derr + "\",\"law\":\"DEF-427 P2 dataset registration (file delivery DEF-465; fail-closed)\"}";
                    const std::string er = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: "
                        + std::to_string(eb.size()) + "\r\nConnection: close\r\n\r\n" + eb;
                    send(fd, er.c_str(), er.size(), 0);
                    close(fd);
                    return;
                }
                const auto dcid = usefuldemand::dataset_identity(dn, bcids);
                bool fresh = false;
                {   std::lock_guard<std::mutex> lk(g_demand_mutex);
                    fresh = g_demand_datasets.find(dcid) == g_demand_datasets.end();
                    if (fresh) g_demand_datasets[dcid] = usefuldemand::RegisteredDataset{dn, bcids};
                }
                char dh[65];
                usefuldemand::cid_to_hex(dcid, dh);
                char dbuf[1024];
                std::snprintf(dbuf, sizeof(dbuf),
                    "{\"dataset_cid\":\"%s\",\"n\":%u,\"batches\":%zu,"
                    "\"registered\":true,\"fresh\":%s,\"delivery\":\"batch_files\","
                    "\"law\":\"sha256('HSMA/POUW/DATASET/v1'||le32(n)||le64(count)||concat(batch_cid)) (DEF-427 P2)\","
                    "\"honest_scope\":\"proves inputs are bound to a committed distinct-batch list; does NOT prove the list is valuable demand (P3)\","
                    "\"usage\":\"submit_gemm with model_cid+dataset_cid+batch_index\"}",
                    dh, dn, bcids.size(), fresh ? "true" : "false");
                body = dbuf;
                content_type = "application/json";
            }
        } else if (dnp == std::string::npos || bpos == std::string::npos) {
            body = "{\"error\":\"register with {\\\"n\\\":N,\\\"batches\\\":[b_hex,...]} or {\\\"n\\\":N,\\\"batch_files\\\":[name,...]} (n*n canonical 32-byte field elements per batch)\"}";
            content_type = "application/json";
        } else {
            const unsigned dn = (unsigned)std::atoi(post_body.c_str() + dnp);
            if (dn == 0 || dn > g_claim_n_max) {
                body = "{\"error\":\"n out of range: 1 <= n <= --claim-n-max (default 256)\"}";
                content_type = "application/json";
            } else {
                // a tolerant scan for the hex items of the "batches" array
                std::vector<std::vector<std::uint8_t>> raw_batches;
                {
                    std::size_t i = bpos;
                    const std::size_t need = (std::size_t)dn * dn * 32;
                    const std::size_t hexlen = need * 2;
                    while (i + 1 < post_body.size()) {
                        if (post_body[i] == '"') {
                            // candidate string: scan for the closing quote
                            std::size_t j = i + 1;
                            bool clean = true;
                            while (j < post_body.size() && post_body[j] != '"') {
                                if (post_body[j] == '\\') { clean = false; break; }
                                ++j;
                            }
                            if (!clean || j >= post_body.size()) break;
                            if (j - i - 1 == hexlen) {
                                std::vector<std::uint8_t> out;
                                auto hx = [](char c) -> int {
                                    if (c >= '0' && c <= '9') return c - '0';
                                    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                                    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                                    return -1; };
                                bool okb = true;
                                for (std::size_t k = 0; k < need && okb; ++k) {
                                    const int hi = hx(post_body[i + 1 + 2*k]);
                                    const int lo = hx(post_body[i + 2 + 2*k]);
                                    if (hi < 0 || lo < 0) okb = false;
                                    else out.push_back((std::uint8_t)((hi << 4) | lo));
                                }
                                if (okb) raw_batches.push_back(std::move(out));
                            }
                            i = j + 1;
                        } else {
                            ++i;
                        }
                    }
                }
                const char* derr = nullptr;
                if (raw_batches.empty()) derr = "batches must be a non-empty array of n*n canonical 32-byte-element hex strings";
                if (!derr && raw_batches.size() > 4096) derr = "too many batches (cap 4096 per dataset)";
                std::vector<usefulwork::ContentId> bcids;
                if (!derr) {
                    for (const auto& rb : raw_batches) {
                        usefulwork::ContentId bc{};
                        auto bch = usefuldemand::batch_commitment(rb.data(), rb.size());
                        bc = bch;
                        bcids.push_back(bc);
                    }
                    if (!usefuldemand::dataset_law_ok(bcids))
                        derr = "dataset registration REJECTED: duplicate batch commitments (the index-replay hole — each batch must be distinct)";
                }
                if (derr) {
                    // fail-closed: a malformed registration is a real 400 (an
                    // error body with a 200 would be a lying receipt)
                    const std::string eb = std::string("{\"error\":\"") + derr
                        + "\",\"law\":\"DEF-427 P2 dataset registration (fail-closed)\"}";
                    const std::string er = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: "
                        + std::to_string(eb.size()) + "\r\nConnection: close\r\n\r\n" + eb;
                    send(fd, er.c_str(), er.size(), 0);
                    close(fd);
                    return;
                } else {
                    const auto dcid = usefuldemand::dataset_identity(dn, bcids);
                    bool fresh = false;
                    {   std::lock_guard<std::mutex> lk(g_demand_mutex);
                        fresh = g_demand_datasets.find(dcid) == g_demand_datasets.end();
                        if (fresh) g_demand_datasets[dcid] = usefuldemand::RegisteredDataset{dn, bcids};
                    }
                    char dh[65];
                    usefuldemand::cid_to_hex(dcid, dh);
                    char dbuf[1024];
                    std::snprintf(dbuf, sizeof(dbuf),
                        "{\"dataset_cid\":\"%s\",\"n\":%u,\"batches\":%zu,"
                        "\"registered\":true,\"fresh\":%s,"
                        "\"law\":\"sha256('HSMA/POUW/DATASET/v1'||le32(n)||le64(count)||concat(batch_cid)) (DEF-427 P2)\","
                        "\"honest_scope\":\"proves inputs are bound to a committed distinct-batch list; does NOT prove the list is valuable demand (P3)\","
                        "\"usage\":\"submit_gemm with model_cid+dataset_cid+batch_index\"}",
                        dh, dn, bcids.size(), fresh ? "true" : "false");
                    body = dbuf;
                    content_type = "application/json";
                }
            }
        }
    } else if (method == "GET" && path == "/datasets") {
        // DEF-427: the public dataset directory (the /models discovery analog).
        std::string js;
        {   std::lock_guard<std::mutex> lk(g_demand_mutex);
            js = "{\"registry_size\":" + std::to_string(g_demand_datasets.size()) + ",\"datasets\":[";
            bool first = true;
            for (const auto& [dcid, ds] : g_demand_datasets) {
                if (!first) js += ",";
                first = false;
                char dh[65];
                usefuldemand::cid_to_hex(dcid, dh);
                js += std::string("{\"dataset_cid\":\"") + dh + "\",\"n\":" + std::to_string(ds.n)
                    + ",\"batches\":" + std::to_string(ds.batches.size()) + "}";
                if (js.size() > 16384) { js += ",\"...\":\"truncated\""; break; }
            }
        }
        js += "]}";
        body = js;
        content_type = "application/json";
    } else if (method == "GET" && path == "/models") {
        // Phase 6.20: the public model directory — the discovery layer.
        std::string js;
        {   std::lock_guard<std::mutex> lk(g_model_mutex);
            js = "{\"registry_size\":" + std::to_string(g_model_registry.size()) + ",\"models\":[";
            bool first = true;
            for (const auto& [mid, Cm] : g_model_registry.entries()) {
                if (!first) js += ",";
                first = false;
                js += "{\"model_id\":" + std::to_string(mid)
                    + ",\"C\":\"" + pouw::mcommit::to_hex(Cm.C) + "\"}";
                if (js.size() > 16384) { js += ",\"...\":\"truncated\""; break; }
            }
        }
        js += "]}";
        body = js;
        content_type = "application/json";
    } else if (method == "GET" && path.rfind("/claim_inputs/", 0) == 0) {
        // Phase 6.17 v2: the claim preimage — served to epoch-verifiers.
        // AUTH REQUIRED. Returns A/B hex + result hex for independent re-verification.
        if (auth_key.empty() || !validate_api_key(auth_key)) {
            std::string e = "{\"error\":\"invalid API key\"}";
            std::string er = "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: "
                + std::to_string(e.size()) + "\r\nConnection: close\r\n\r\n" + e;
            send(fd, er.c_str(), er.size(), 0);
            close(fd);
            return;
        }
        std::uint64_t cid = std::strtoull(path.c_str() + 14, nullptr, 10);
        {   std::lock_guard<std::mutex> lk(g_work_mutex);
            auto it = g_work_done.find(cid);
            if (it != g_work_done.end() && it->second.has_inputs && it->second.verified) {
                const auto& w = it->second;
                auto to_hex = [](const std::vector<fp::fe>& v) {
                    static const char* d = "0123456789abcdef";
                    std::string out; out.reserve(v.size()*64);
                    for (const auto& f : v) {
                        std::uint8_t b[32];
                        fp::fe_to_le_bytes(f, reinterpret_cast<std::byte*>(b));
                        for (int k = 0; k < 32; ++k) { out += d[b[k] >> 4]; out += d[b[k] & 15]; }
                    }
                    return out; };
                auto bytes_hex = [](const std::vector<std::uint8_t>& v) {
                    static const char* d = "0123456789abcdef";
                    std::string out; out.reserve(v.size()*2);
                    for (std::uint8_t b : v) { out += d[b >> 4]; out += d[b & 15]; }
                    return out; };
                std::string j = "{\"work_id\":" + std::to_string(w.id) + ",\"n\":" + std::to_string(w.n)
                    + ",\"a\":\"" + to_hex(w.A_in) + "\",\"b\":\"" + to_hex(w.B_in)
                    + "\",\"c\":\"" + bytes_hex(w.result_bytes) + "\"}";
                std::string r = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                    + std::to_string(j.size()) + "\r\nConnection: close\r\n\r\n" + j;
                send(fd, r.c_str(), r.size(), 0);
                close(fd);
                return;
            }
        }
        std::string nf = "{\"error\":\"claim not found or lacks inputs\"}";
        std::string nr = "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: "
            + std::to_string(nf.size()) + "\r\nConnection: close\r\n\r\n" + nf;
        send(fd, nr.c_str(), nr.size(), 0);
        close(fd);
        return;
    } else if (method == "GET" && path == "/dkg") {
        // Phase 6.17 v2 s4: the DKG rotation receipt — PUBLIC. The node's
        // threshold committee is re-dealt every epoch from the beacon chain
        // (vss::deal with prev = the chain tip). Transparency route: the
        // aggregate public key, the config, the share-verification count.
        // No secret shares live on this route — aggregate pk C[0] is [f(0)]G2,
        // a public commitment by construction.
        char db[768];
        std::snprintf(db, sizeof(db),
            "{\"route\":\"dkg-rotation 6.17 v2 s4\",\"has\":%s,\"epoch\":%u,"
            "\"n\":%u,\"t\":%u,\"shares_verified\":%u,\"agg_pk\":\"%s\","
            "\"note\":\"committee re-dealt per epoch, seeded by the beacon chain tip; production capstone 224/112\"}",
            ns.dkg_has ? "true" : "false", ns.dkg_epoch, ns.dkg_n, ns.dkg_t,
            ns.dkg_shares_ok, ns.dkg_agg_pk_hex.c_str());
        body = db;
        content_type = "application/json";
    } else if (method == "GET" && path == "/verifier") {
        // Phase 6.17 v2 s2: the rotating epoch-verifier receipt — PUBLIC.
        // Transparency route: no key material, no preimage bytes — only the
        // rotation schedule and the last deep-audit verdict. Any fleet member
        // can re-derive the schedule from the chain (select_index is public).
        char vb[1600];
        std::snprintf(vb, sizeof(vb),
            "{\"route\":\"epoch-verifier 6.17 v2 s2\",\"epoch\":%u,\"rotations\":%llu,"
            "\"pool_size\":%zu,\"selected_work_id\":%llu,"
            "\"identity_ok\":%s,\"recompute_ran\":%s,\"recompute_ok\":%s,"
            "\"pass\":%s,\"has_receipt\":%s,\"claim_identity\":\"%s\","
            "\"pool\":{\"has\":%s,\"size\":%llu,\"tier1_ok\":%llu,\"tier1_bad\":%llu,"
            "\"structure_bad\":%llu,\"unknown_work\":%llu,\"tier2_ran\":%llu,"
            "\"tier2_ok\":%llu,\"tier2_bad\":%llu,\"tier2_skipped_budget\":%llu,"
            "\"macs_spent\":%llu,\"content_dupes\":%llu,\"pass\":%s},"
            "\"note\":\"sample rotates with the epoch beacon; recompute runs at the MEASURED rung (n<=256, the 6.16 receipt); the pool receipt is aggregate (tier-1 for ALL claims); content_dupes = claims whose canonical workload identity repeats in the pool — reported per DEF-426, the first occurrence took the credit\"}",
            ns.verifier_epoch, (unsigned long long)ns.verifier_rotations,
            ns.verifier_pool, (unsigned long long)ns.verifier_work_id,
            ns.verifier_digest_ok ? "true" : "false",
            ns.verifier_recompute_ran ? "true" : "false",
            ns.verifier_recompute_ok ? "true" : "false",
            ns.verifier_pass ? "true" : "false",
            ns.verifier_has_receipt ? "true" : "false",
            ns.verifier_identity_hex.c_str(),
            ns.pool_has ? "true" : "false",
            (unsigned long long)ns.pool_size,
            (unsigned long long)ns.pool_tier1_ok, (unsigned long long)ns.pool_tier1_bad,
            (unsigned long long)ns.pool_structure_bad, (unsigned long long)ns.pool_unknown_work,
            (unsigned long long)ns.pool_tier2_ran, (unsigned long long)ns.pool_tier2_ok,
            (unsigned long long)ns.pool_tier2_bad, (unsigned long long)ns.pool_tier2_skipped,
            (unsigned long long)ns.pool_macs_spent,
            (unsigned long long)ns.pool_content_dupes,
            ns.pool_pass ? "true" : "false");
        body = vb;
        // DEF-427: the demand-policy receipt — a 0-credit usefulness event is
        // REPORTED, never silent (the DEF-426 discipline at the economics layer).
        {
            char ds[640];
            std::snprintf(ds, sizeof(ds),
                ",\"demand\":{\"policy\":\"%s\",\"settled_provenanced\":%llu,"
                "\"zero_unbound\":%llu,\"zero_unprovenanced\":%llu,\"zero_duplicate_v2\":%llu,"
                "\"models_registered\":%zu,\"datasets_registered\":%zu,"
                "\"law\":\"DEF-427 (P1/P2; docs/ECONOMIC_USEFULNESS_DESIGN.md)\"}}",
                g_demand_policy.c_str(),
                (unsigned long long)g_demand_settled_prov,
                (unsigned long long)g_demand_zero_unbound,
                (unsigned long long)g_demand_zero_unprov,
                (unsigned long long)g_demand_zero_dupv2,
                g_demand_models.size(), g_demand_datasets.size());
            body = body.substr(0, body.size() - 1) + ds;
        }
        // P13: the chain + shape receipt — 0-credit chain events, the
        // semantic-credit accounting and the LAST claim's INTERNAL proof
        // economics (gemm / prove / verify measured SEPARATELY, CA-R403).
        {
            char ps[1600];
            ProofMetrics pm;
            {   std::lock_guard<std::mutex> lk(g_proof_metrics_mutex);
                pm = g_last_proof_metrics;
            }
            std::size_t chain_parents = 0;
            {   std::lock_guard<std::mutex> lk(g_chain_mutex);
                chain_parents = g_chain_commits.size();
            }
            std::snprintf(ps, sizeof(ps),
                ",\"chain\":{\"parents_committed\":%zu,\"edges_settled\":%llu,"
                "\"zero_broken\":%llu,\"law\":\"DEF-428 (node-enforced verified-artifact edges; DEF-431 softmax op)\"},"
                "\"chain_bounds\":{\"entries\":%zu,\"cap\":%llu,\"quota_epoch\":%llu,"
                "\"admitted_this_epoch\":%llu,\"refused_cap\":%llu,\"refused_quota\":%llu,"
                "\"retention_epochs\":%llu,\"expired_edges\":%llu,\"ineligible_skipped\":%llu,"
                "\"law\":\"DEF-430 (commitment follows credit; loud refusals)\"},"
                "\"verify_mode\":\"%s\","
                "\"shape\":{\"law\":\"%s\",\"semantic_claims\":%llu,\"semantic_macs\":%llu,"
                "\"law_ref\":\"DEF-429\"},"
                "\"proof_metrics\":{\"work_id\":%llu,\"n\":%u,\"gemm_ms\":%llu.%03llu,"
                "\"prove_ms\":%llu.%03llu,\"verify_ms\":%llu.%03llu,"
                "\"proof_struct_bytes\":%zu,\"proof_wire_bytes\":%zu,"
                "\"proof_rounds\":%zu,"
                "\"note\":\"proof_struct_bytes is the IN-MEMORY sizeof(GemmProofV2); "
                "proof_wire_bytes is the SERIALIZED transport (the proofserde v1 blob; "
                "0 on the recompute path, where the proof is verified in-process and "
                "never serialized) — the two numbers are DIFFERENT and both are named "
                "(CA-R400/CA-R403; the P16 review note fixed the v1 conflation); under "
                "--verify-mode external-proof gemm_ms/prove_ms are 0 BY DESIGN — the "
                "node never recomputes or proves, it verifies the worker's proof (CA-R405)\"}}",
                chain_parents,
                (unsigned long long)g_chain_edges_settled,
                (unsigned long long)g_chain_zero_broken,
                chain_parents,
                (unsigned long long)g_chain_cap,
                (unsigned long long)g_chain_quota_epoch,
                (unsigned long long)g_chain_admitted_epoch,
                (unsigned long long)g_chain_refused_cap,
                (unsigned long long)g_chain_refused_quota,
                (unsigned long long)g_chain_retention_epochs,
                (unsigned long long)g_chain_expired_edges,
                (unsigned long long)g_chain_ineligible_skipped,
                g_verify_mode.c_str(),
                g_shape_law.c_str(),
                (unsigned long long)g_shape_semantic_claims,
                (unsigned long long)g_shape_semantic_macs,
                (unsigned long long)pm.work_id, pm.n,
                (unsigned long long)(pm.gemm_us / 1000ull), (unsigned long long)(pm.gemm_us % 1000ull),
                (unsigned long long)(pm.prove_us / 1000ull), (unsigned long long)(pm.prove_us % 1000ull),
                (unsigned long long)(pm.verify_us / 1000ull), (unsigned long long)(pm.verify_us % 1000ull),
                pm.proof_struct_bytes, pm.proof_wire_bytes, pm.proof_rounds);
            body = body.substr(0, body.size() - 1) + ps;
        }
        content_type = "application/json";
    } else if (method == "GET" && path.rfind("/result/", 0) == 0) {
        // Phase 6.2: result lookup
        std::uint64_t wid = std::strtoull(path.c_str() + 8, nullptr, 10);
        char rbuf[256];
        {   std::lock_guard<std::mutex> lk(g_work_mutex);
            auto it = g_work_done.find(wid);
            if (it != g_work_done.end()) {
                std::snprintf(rbuf, sizeof(rbuf),
                    "{\"work_id\":%llu,\"status\":\"%s\",\"verified\":%s}",
                    (unsigned long long)wid,
                    it->second.verified ? "DONE" : "FAILED",
                    it->second.verified ? "true" : "false");
                body = rbuf;
                content_type = "application/json";
                if (it->second.has_result && !it->second.result_bytes.empty()) {
                    static const char* hexd = "0123456789abcdef";
                    std::string hx; hx.reserve(it->second.result_bytes.size() * 2);
                    for (std::uint8_t b : it->second.result_bytes) { hx += hexd[b >> 4]; hx += hexd[b & 15]; }
                    const std::size_t cut = body.find_last_of('}');
                    if (cut != std::string::npos) body = body.substr(0, cut) + ",\"result\":\"" + hx + "\"}";
                }
            } else {
                // check pending queue
                bool found = false;
                for (const auto& w : g_work_queue) {
                    if (w.id == wid) {
                        std::snprintf(rbuf, sizeof(rbuf),
                            "{\"work_id\":%llu,\"status\":\"QUEUED\"}", (unsigned long long)wid);
                        body = rbuf;
                        content_type = "application/json";
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    body = "{\"error\":\"not found\"}";
                    content_type = "application/json";
                }
            }
        }    } else if (method == "GET" && path == "/fleet") {
        char tmp[256];
        std::snprintf(tmp, sizeof(tmp),
            "{\"peers\":%u,\"uptime_s\":%llu,\"hb_consensus\":%llu,"
            "\"pouw_weight\":%llu,\"pouw_verify\":\"%s\"}",
            ns.peer_count, (unsigned long long)ns.uptime_s,
            (unsigned long long)ns.hb_consensus,
            (unsigned long long)ns.pouw_weight, ns.pouw_verify.c_str());
        body = tmp;
        content_type = "application/json";
    } else if (path == "/api" || path == "/api/") {
        body = build_json(ns);
        content_type = "application/json";
    } else {
        body = build_html(ns);
        content_type = "text/html";
    }
    
    char hdr[256];
    std::snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "\r\n", content_type.c_str(), body.size());
    
    std::string response(hdr);
    response += body;
    send(fd, response.data(), response.size(), 0);
    close(fd);   // DEF-302: Connection: close is DECLARED — honor it on every path
}

// the explorer server: runs in a background thread
inline void run_explorer(unsigned port, const NodeState& ns) noexcept {
    // port is parameterized: Node 1 uses p2p_port (e.g. 31233 -> explorer 32233),
    // Node 2 uses p2p_port + 1000 (e.g. 31234 -> explorer 32234).
    // The caller (epoch_node.cpp) decides the explorer port based on the P2P port.
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return;
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons((std::uint16_t)port);
    if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) { close(fd); return; }
    if (listen(fd, 4) < 0) { close(fd); return; }
    
    std::printf("[explorer] HTTP server listening on port %u\n", port);
    std::printf("[explorer] open http://localhost:%u in a browser\n", port);
    
    while (true) {
        struct sockaddr_in client{};
        socklen_t clen = sizeof(client);
        int cfd = accept(fd, (struct sockaddr*)&client, &clen);
        // P5-D: read timeout — a client that connects but never sends
        // a complete request must not freeze the explorer thread forever
        struct timeval rcv_tv{.tv_sec = 5, .tv_usec = 0};
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &rcv_tv, sizeof(rcv_tv));
        if (cfd < 0) continue;
        serve_request(cfd, ns);
        close(cfd);
    }
}

} // namespace hsma::explorer
