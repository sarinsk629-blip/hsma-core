# HSMA — Protocol Review Packet

**Status:** P13. **Purpose:** the entry point for an INDEPENDENT cryptographic/protocol reviewer, as required by the project's own discipline (DEF-427's scope note, CA-R398 lineage, the external review's priority 4: "Introduce an independent cryptographic/protocol reviewer... claim-decree payload, epoch commitment, and agreement gate changes must be reviewed BEFORE implementation").

**The deal this packet offers a reviewer:** the deferred 5.1-5.4 fleet path (cross-node content dedup) touches the consensus-adjacent payload law. HSMA has deliberately NOT implemented it without independent review. This packet gives the reviewer everything needed to review the CURRENT law and the PLANNED diffs: file:line anchors, the exact payload layouts, the invariants, the conformance entry points, and the specific questions HSMA wants attacked.

---

## 1. Scope boundary (what this packet covers)

| In scope (review these) | Out of scope (documented elsewhere) |
|-------------------------|-------------------------------------|
| The claim-decree payload law and its planned 5.1 extension | Threshold DKG internals (P5, `docs/DECISIONS.md` DEF-381..388) |
| The epoch-header useful-work tail law + the digest-agreement gate | Folding/WHIR soundness (P4; DEF-400..407) |
| The DEF-426 content-identity law + registry | Consensus sampling law (P2, test_step66) |
| The DEF-427 demand law (model/dataset registries, cid_v2, strict classification) | Token/reward economics (deliberately unimplemented; CA-R395/398 guardrail) |
| The restart window (T2/T3 threat entries) and the 5.2 boot-rebuild plan | OP-SEC of the operator (keys are self-serve, memory-only) |

## 2. The current laws, with anchors

### 2.1 Claim-decree payload (the thing 5.1 wants to change)

Construction: `tools/epoch_node.cpp` ~1604-1626. The layout today (43 bytes):

```
[claim_id(32)][work_id(8, LE)][n(2, BE)][0xC1]
```

- `claim_id = SHA256( le64(work_id) || le64(n) || ic(32) || result_bytes[0..32) )` — binds the work identity, shape, input commitment and the verified result prefix.
- `ic` (the input commitment) = SHA256(a_bytes || b_bytes) (32B LE field elements, canonical).
- Fold site: the payload rides `handle_decree()` into the epoch accumulator; the quorum audit samples it (`tools/epoch_node.cpp` ~1295, structure+linkage check; `include/hsma/verifier.hpp` ~52-107 — the 43-byte contract, the 0xC1 marker, the id/n linkage).
- **Reviewer question Q1:** the payload binds `work_id` (submitter-relative) but NOT the content identity `cid` and NOT `model_cid`. Two honest nodes settling the same bytes under different work ids produce DIFFERENT decrees — cross-node dedup is therefore impossible at the header today (threat T3). The 5.1 plan (below) fixes this; review whether the extension preserves the 43-byte audit contract or should bump the marker/length law.

### 2.2 Settlement law (credit/content/demand)

- Credit + content: `include/hsma/usefulwork.hpp` — a claim settles its MEASURED `n^3` exactly once per content identity; the composed overload credits `SHA256("HSMA/POUW/WORK-CONTENT/v1" || le32(n) || ic)` once, process-persistently (deliberately survives the epoch ceremony reset — that clearing WAS replay hole T2).
- Demand classification (strict): `tools/epoch_node.cpp` ~1495-1560 re-derives the class from VERIFIER-HELD bytes (`model_binding_ok`, `provenance_ok`, `content_identity_v2` — the submitted paperwork is never trusted on its own); `include/hsma/usefuldemand.hpp` owns the identities:
  - `model_cid = SHA256("HSMA/POUW/MODEL/v1" || le32(n) || a_bytes)` (~:139)
  - `dataset_cid = SHA256("HSMA/POUW/DATASET/v1" || le32(n) || le64(count) || concat(batch_cid))`, batch_cid over `b_bytes`, distinct-batch registration law (~:173-184)
  - `cid_v2 = SHA256("HSMA/POUW/WORK-CONTENT/v2" || le32(n) || ic || model_cid)` — the dataset is DELIBERATELY EXCLUDED (provenance is evidence, not identity — CA-R397).
- Registries: `explorer.hpp` `g_content_settled` (v1), `g_demand_models` / `g_demand_datasets` (v2) — **node-local, process-lifetime**. THE OPEN HOLE: restart loses them (T2), and another node never sees them (T3).
- **Reviewer questions Q2/Q3:** (Q2) is `cid_v2`'s exclusion of the dataset sound under the planned 5.3 epoch-header commitment (can any re-papering mint a fresh identity once the header commits content)? (Q3) the strict classification re-derives from verifier-held bytes — is there any path where paperwork (model_cid/dataset_cid/batch_index) influences settlement WITHOUT re-derivation?

### 2.3 Epoch header tail + agreement gate

- The epoch header carries `(useful_weight, claims)` (~928 B) under a TAIL LAW admitting only arithmetically possible pairs for the fleet band (`claims*65^3 <= weight <= claims*256^3`); a violating header is dropped, never re-gossiped.
- A counterparty's useful weight credits ONLY inside the epoch digest-AGREEMENT gate (the same gate the epoch GEMM weight uses) — settlement follows recheck, never declaration (DEF-422; CA-R389/390).
- **Reviewer question Q4:** the tail law bounds (65^3, 256^3) hard-code the CURRENT band. 5.3's content commitment must decide: does the header commit the SETTLED CONTENT SET (a Merkle root over cids) or only aggregate weight? The former is what actually kills cross-node double-count; the latter is cheaper but weaker. HSMA's plan commits the set (5.3); review the Merkle-law choice (leaf = cid_v2 || settled_macs) and the header-size budget.

## 3. The planned diffs (what HSMA wants reviewed BEFORE implementation)

### 5.1 — cid into the decree payload

```
-current-: [claim_id(32)][work_id(8)][n(2)][0xC1]                          (43B)
-proposed-: [claim_id(32)][work_id(8)][n(2)][0xC1][cid(32)][cid_v2(32)][0x01]
```
- `cid` (v1 content identity) joins first so legacy validators can still audit structure+linkage; the trailing version byte `0x01` marks the extended form. The quorum-audit law extends accordingly (`verifier.hpp` structure check).
- Review focus: payload malleability (is any field forgeable without breaking `claim_id`?), the migration law (nodes MUST accept 43B forms for one epoch grace, then reject — or a hard cut?), and whether `work_id` should stop being in the payload at all (it is submitter-local; the audit linkage may want the submitter identity instead).

### 5.2 — boot-time registry rebuild

- On boot, the node rebuilds `g_content_settled` + the demand registries from ITS OWN settled epoch history (the claim-decrees it folded carry everything needed once 5.1 lands). Kills the restart window (T2) without trusting peers.
- Review focus: is local-history rebuild sufficient, or does a node that was OFFLINE for k epochs need a peer-provided content commitment (which pulls 5.3 forward)? The honest answer probably is: 5.2 alone shrinks T2 but does not close T3 — say so in the threat model, do not blur it.

### 5.3 — epoch-header content commitment + agreement-gate extension

- Header gains a content root: `content_root = Merkle(cid_v2_i || settled_macs_i)` over the epoch's settled claims; the agreement gate requires BOTH the digest agreement AND content-root agreement before counterparties credit each other's useful weight.
- Review focus: header budget (current 928 B tail + 32 B root), the empty-epoch law (root of the empty set — a defined constant, not a hack), and the replay question (Q2).

### 5.4 — network-wide once-only

- With 5.1-5.3 in, "settled once" becomes a fleet property: a content identity settles on exactly one node per epoch window and the content roots make cross-node double-count detectable by any auditor holding two headers.
- Review focus: the dispute path (two headers claiming the same cid — who arbitrates, what slash/penalty law applies, and what the honest node does on detection). HSMA's current answer: the agreement gate simply refuses credit on mismatch; penalty economics are deferred with the token guardrail.

### 5.5 (P13, IMPLEMENTED — review the implementation, retroactively authorized by the directing review) — the chain law + the shape law

- **DEF-428 (chain law), `include/hsma/usefulchain.hpp` + `explorer.hpp` g_chain_commits + the settlement site in `epoch_node.cpp`:** at a parent's settlement the verifier commits its recomputed C under identity/relu/transpose — `chain_commitment(op) = SHA256("HSMA/POUW/CHAIN-<OP>/v1" || le32(n) || op_bytes)` — keyed by the parent's v1 content identity, process-persistent. A child declares up to two edges (chain_a/chain_b + op); the submit gate re-derives (fail-closed 400 naming the edge, no work id) and settlement re-derives from the verifier-held bytes (0 MACs CHAIN_BROKEN, both demand policies). The relu op uses the SIGNED field interpretation (positive iff canonical v <= (p-1)/2 — the half-point rule, fixture-pinned).
- **DEF-429 (shape law):** rows_m declared -> the node verifies rows [m, n) of canonical 'a' are EXACTLY zero -> credit = m·n·n (semantic), under the LOUD --shape-law exact flag (default padded = the n^3 law unchanged). The epoch-header TAIL LAW is versioned: tail_law_ok_v2 = floor 65^2/claim (was 65^3), ceiling unchanged, ONLY on exact-law nodes; a padded peer may drop an exact node's header — the documented migration boundary until fleet upgrade.
- **Reviewer questions (NEW):**
  - **Q5 (chain-law soundness):** the chain registry keys commitments by the parent's v1 content identity and never expires. Is commitment-keying by content identity sound once 5.1-5.4 land (two nodes settling the same content -> two commitment entries — which wins?), and is the no-expiry law a memory/DoS surface a fleet attacker can farm (commitment inflation by junk parents)? HSMA's current answer: node-local + first-write-wins + junk parents settle 0 under strict, so a fleet attacker pays full price to inflate ANOTHER node's memory — but the fleet-path design must own it explicitly.
  - **Q6 (the tail-law floor):** is 65^2 the right per-claim semantic floor for exact-law headers, or does the floor need to be per-epoch semantic commitment (a Merkle root over (cid, semantic_macs) leaves — 5.3's content root) before mixed-shape fleets are safe? The single-node migration is documented; the MIXED-FLEET case (padded peers dropping exact headers) is the honest boundary until this is answered.
  - **Q7 (the signed-interpretation boundary):** the relu op treats canonical v as signed-positive iff v <= (p-1)/2. Any OTHER op added to the chain registry (LayerNorm, quantized-softmax tables) must state its integer law THIS explicitly BEFORE implementation — is the half-point convention the right house law to codify?
- **P13 evidence:** conformance/test_step76_chain_shape.cpp (S1-S4, Python-mirror fixtures), receipts: receipt_complete_model_v2.json (the chain-isolation probe — DEF-428 strictly stronger than DEF-427 provenance), receipt_pouw_benchmark_v2.json (proof economics separated: gemm/prove/verify per claim, 512 B / 7-round proof structural size), receipt_attention_path.json (both-side chain edges + op-confusion rejection; the softmax hop disclosed client-pinned — threat-model residual #6).

## 4. Conformance entry points (what already pins the current law)

| Law | Conformance | Live receipt |
|-----|-------------|--------------|
| API contract (auth, bands, field swap, ingestion) | `conformance/test_step73*.cpp` over the REAL `serve_request` | receipts 65/64 |
| Content identity + 409 gate + pool dupes | `conformance/test_step74*.cpp` | `receipt_trivial_mutation_probe.json` (the 90% finding), dup probes |
| Demand law (identities, registration, strict matrix) | `conformance/test_step75*.cpp` incl. hardcoded Python-mirror fixtures | `receipt_p12_demand_policy.json` (FARMING CLOSED) |
| Chain + shape laws (DEF-428/429) | `conformance/test_step76*.cpp` incl. Python-mirror op-commitment fixtures | `receipt_complete_model_v2.json` (chain-isolation probe), `receipt_attention_path.json` |
| Complete-model chain (client-pinned) | `examples/pouw_experiment/complete_model_experiment.py` | `receipt_complete_model.json` |
| Complete-model chain NODE-ENFORCED + semantic credit | `examples/pouw_experiment/complete_model_v2.py` | `receipt_complete_model_v2.json` |
| Verification economics (end-to-end) | `examples/pouw_experiment/pouw_benchmark.py` | `receipt_pouw_benchmark.json` |
| Proof economics SEPARATED (CA-R403) | `examples/pouw_experiment/pouw_benchmark_v2.py` | `receipt_pouw_benchmark_v2.json` |

The pure-Python identity mirrors (hashlib one-liners) are pinned INSIDE the conformance fixtures — a reviewer can re-derive every identity independently of the C++ code.

## 5. Known weaknesses the reviewer should NOT spend time discovering twice

(All documented in `docs/POUW_THREAT_MODEL.md`; listed here so the review starts at the frontier.)

1. **T3 cross-node double-count** — the hole 5.1-5.4 exists to close.
2. **T2 restart window** — process-lifetime registries (5.2).
3. **Sybil-open registration** — anyone can register a model/dataset (P1.5 identity/bond step is the owned path; the honest_scope field says this in the API response itself).
4. **P3 demand unauthenticated** — nothing proves anyone wanted the computation (design space; token guardrail).
5. **Single-host evidence** — every live receipt is one node on one host; the two-physical-machine run is a milestone, not a claim.
6. **The settlement shape pays `n^3`** — OWNED AT P13 (DEF-429): a rows_m claim pays its SEMANTIC m*n*n under the loud --shape-law exact flag (the readout now settles 42,250, measured in receipt_complete_model_v2.json); the DEFAULT remains the padded n^3 law (CA-R398), and the tail-law v2 migration boundary is reviewer question Q6.
7. **Nonlinear hops (softmax / LayerNorm) are client-pinned** — NEW at P13 (threat-model residual #6): the attention receipt's softmax hop derives from the NODE-VERIFIED scores but the node cannot re-derive it; the certified-table law is the owned path, and the hop is disclosed in every receipt until then.

## 6. What HSMA asks of the reviewer (the concrete deliverable)

1. Attack the 5.1-5.4 payloads/invariants in section 3 — malleability, migration, empty-set, dispute.
2. Answer Q1-Q4 explicitly (agree/disagree with the designed answers; the register records the outcome either way).
3. Name anything in sections 2-3 whose threat model is WRONG (not just incomplete).
4. Judge whether `cid_v2`'s dataset exclusion (CA-R397) survives 5.3's header commitment.

The project's commitment: every review finding lands in `docs/DECISIONS.md` as DEF-*/CA-* with evidence, fix, and a generalizable law — the same treatment every external review has received since P7. No consensus/decree/header rule changes land before this review's outcome is recorded.
