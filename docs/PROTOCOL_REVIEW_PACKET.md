# HSMA — Protocol Review Packet

**Status:** P16 (DEF-434: the LayerNorm v1->v2 mathematical correction owned — see 5.7). **Purpose:** the entry point for an INDEPENDENT cryptographic/protocol reviewer, as required by the project's own discipline (DEF-427's scope note, CA-R398 lineage, the external review's priority 4: "Introduce an independent cryptographic/protocol reviewer... claim-decree payload, epoch commitment, and agreement gate changes must be reviewed BEFORE implementation").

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

### 5.6 (P14, IMPLEMENTED — review the implementation) — the registry bounds, the certified softmax, the worker/verifier split, the receipt provenance

- **Q5 ANSWERED WITH IMPLEMENTATION — DEF-430 (the registry bounds law), `include/hsma/usefulchain.hpp` + the settlement site:** [eligibility] commitment follows credit — only a claim that SETTLED (uw > 0) becomes a chain parent (`chain_parent_eligible`); 0-credit events (duplicates, CHAIN_BROKEN, unprovenanced junk) can no longer grow the registry (the junk-parent inflation kill; a duplicate loses nothing — its parent entry already exists, first-write-wins). [cap] `--chain-cap N` (default 65536 ≈ 13 MB; 0 = explicitly unbounded = the raw P13 law): at cap a NEW commitment is refused LOUDLY (`chain_admission` → CHAIN_CAP_REACHED, a /verifier counter) — the claim settles but cannot become a parent. [quota] `--chain-quota-epoch N` (default 4096/epoch, ceremony-reset). [retention] `--chain-retention-epochs K` (default 0 = the P13 no-expiry law bit-for-bit unchanged, CA-R398): K >= 1 ages entries — an edge against a parent older than the window is a named EXPIRED failure. [status] `edge_check` names every failure (OK / UNKNOWN_PARENT / EXPIRED / MISMATCH) — the 400 and the settlement zero both carry it. **Reviewer question Q5.1 (NEW):** the eligibility rule keys on SETTLED CREDIT — is that the right parent-eligibility boundary once 5.1-5.4 land (a fleet attacker paying full price under OPEN policy still farms the cap: is the cap + the loud refusal sufficient there, or does OPEN also need the quota tightened?). **Q5.2:** is first-write-wins on content-identical commitments sound when the same content settles on two nodes with DIFFERENT result bytes (a sum-check soundness event, p <= 2(n-1)/p — the entries diverge, which node wins)? The bounds bound MEMORY, not economics — a bond/cost layer stays deferred with the token guardrail (stated, not blurred).
- **Q7 ANSWERED BY DOING IT — DEF-431 (the certified quantized-softmax op), the FOURTH committed derivation:** the integer law is stated IN the header BEFORE the implementation, exactly as Q7 demanded: row of n signed elements (the relu half-point rule); m = signed max; d_i = m - s_i (exact integer difference); numer_i = CERT_EXP[d_i] for d_i <= 64 else 0, CERT_EXP[k] = round(exp(-k)·2^32) hardcoded (irrational for k ≥ 1 — no rounding-mode ambiguity; k ≥ 23 entries round to zero, agreeing with float at the 2^15 scale); out_i = round-half-up(2^15·numer_i/denom) as exact integer division. DEC-090 held: float-free. The attention hop is now NODE-ENFORCED (the S settlement commits H(certified_softmax(S)); the CTX claim declares op=softmax; a different quantized table is a 400 MISMATCH — op-bound across all four ops). **Q7.1 (NEW):** is the half-point signed convention the right house law for the softmax INPUT reading (it already governs relu — DEF-431 reuses it deliberately), and is |certified − float64| ≤ 1 per element an acceptable drift boundary for a quantization of scale 2^15? Residual #6 NARROWS to LayerNorm + other nonlinear ops — each future op must state its integer law this way first.
- **CA-R405 (the worker/verifier split), `include/hsma/proofserde.hpp` + `tools/claim_worker.cpp` + `--verify-mode recompute|external-proof`:** the worker (a separate process/binary) computes C, proves, SELF-CHECKS, and delivers (a, b, C, proof) in the proofserde v1 wire format (fail-closed parse); the external node verifies the FULL v2 chain on the delivered arrays and NEVER performs the n^3 recompute (proof_metrics gemm_ms = 0, prove_ms = 0 BY DESIGN; the ~2.5 KB wire size reported next to the 512 B structural size, CA-R400). Loud modes (CA-R398): c/proof on a recompute node = 400; a claim without them on an external node = 400 naming external-proof; faucet work FAILS loudly. The full law stack holds over proof-verified bytes — the live receipt re-derives a relu CHILD against an EXTERNALLY-settled parent. **Reviewer question Q8 (NEW):** under external-proof the integrity of the settled result rests on the sum-check's deviation-polynomial soundness (<= 2(n-1)/p) instead of verifier recomputation — is the FS-challenge derivation (commitments + dims → gamma/delta, DEF-411b) sufficient to keep the grinding bound at ~2^253 in this mode, and does the O(n^2) operand delivery introduce a malleability the v2 chain misses? **Q9:** the DEF-430 eligibility + the CA-R405 mode interact — an external claim that settles credit commits its parent from PROOF-VERIFIED bytes; a soundness event there (2(n-1)/p) now propagates into the chain graph. Reviewer judgement wanted: is per-claim soundness at field strength acceptable for graph propagation, or should external parents be marked and their retention shortened by default?
- **CA-R404 (the receipt provenance law), `examples/pouw_experiment/provenance.py`:** every receipt binds the full/short commit SHA, the dirty-tree flag + file list, build config, compiler, node-binary SHA256, the experiment command, the node boot command, and the host. The GUARD refuses a dirty-tree receipt unless HSMA_ALLOW_DIRTY=1 (loudly recorded). Evidence discipline: code commit FIRST, run on the clean checkout, receipts commit SECOND — the P13 gap (receipts naming f9218d8e0def) is structurally closed.
- **P14 evidence:** conformance/test_step77_registry_bounds.cpp (S1-S4) + conformance/test_step78_softmax_law.cpp (S1-S4, incl. the certified-table Python-mirror pins and the round-half-up direction pinned at 31140); receipts (all CA-R404-bound, two-commit discipline): receipt_worker_verifier_split.json (9/9), receipt_attention_path.json (9/9 — the P14 softmax gates), receipt_complete_model_v2.json + receipt_pouw_benchmark_v2.json (regenerated at the P14 commit).

### 5.7 (P15, IMPLEMENTED — review the implementation) — the parser law, the resource bounds, the fleet rehearsal

- **DEF-432 (the transcript-dimension law), `include/hsma/proofserde.hpp` — the external review's CRITICAL finding fixed:** the P14 parser resized its transcript vectors from the UNTRUSTED tnv (a ~213-byte blob declaring tnv = 2^32-1 demanded ~687 GB; resize value-initializes, so the zero-fill precedes the first claim byte; the trailing-byte check fired only after — independently confirmed before the fix). The law: tnv == kdim(inner) (derived from the shape), onv == tnv, td == od == 2, expect_nv <= 24, the length bounded to a window BEFORE the T vectors allocate and then EXACTLY len == 221 + 32*(5*tnv + 4*onv + 6); the ingestion layer caps the blob at 1 MiB. **Reviewer question Q10 (NEW):** the exact-length law makes the wire format strictly shape-determined — is there ANY legitimate proof whose serialized length is not a pure function of (rows, cols, inner)? If a future transcript format varies (a batching aggregation, a different degree), the law must be versioned explicitly (a proofserde v2), never relaxed in place.
- **THE RESOURCE BOUNDS:** the HTTP body was already capped at 16 MB with per-recv SO_RCVTIMEO (CA-R296); the proof blob gains the 1 MiB admission cap; the work queue gains --queue-cap (default 64, loud 429 QUEUE_FULL with the count, checked inside the queue lock). Per-identity rate limiting EXISTS (10 req/min/key); fleet-level per-identity bounds are the 5.1-5.4 reviewer's domain.
- **THE FLEET REHEARSAL (the review's Priority 2, one-host honest scope), `examples/pouw_experiment/fleet_rehearsal.py`:** three peered nodes on three loopback addresses, three independent keys; measured LIVE: the split on fleet member B (gemm=0/prove=0), the T3 cross-node double-count (the same content settled FULL on both nodes — the honest boundary, measured), the chain registry's node-locality (the edge is 400 UNKNOWN_PARENT on B, accepted on A), the parser attack survived (DEF-432 named in the node log, node kept serving), the queue bound named its 429. **Q11 (NEW):** the T3 measurement is the fleet evidence the 5.1-5.4 design must answer — does the reviewer agree the correct interim fleet law is LOUD MEASUREMENT of the boundary (this receipt) rather than a partial dedup that could silently fork consensus?
- **P15 evidence:** conformance/test_step79_proof_parser_fuzz.cpp (the honest-format round trip + the fuzz wall); receipt_fleet_rehearsal.json (F1-F8); the split receipt regenerated at the P15 commit (the wire format re-proven under the new law).
- **DEF-433 (the certified LayerNorm op), `include/hsma/usefulchain.hpp` — the review's Priority 3 first clause:** the FIFTH committed derivation op, integer law stated in the header BEFORE the implementation (the Q7 rule, again): certified domain |s_i| < 2^32 (outside it the row is degenerate — zeros, stated); mu = floor((2T+n)/(2n)) with TRUE floor semantics (the fixture [-1,-5,-1,-9] pins mu = -4, killing the C++ truncation-toward-zero trap by construction); den = SS + n (the epsilon variance floor); isqrt = integer Newton floor root pinned against math.isqrt; out_i = floor((2*2^15*delta_i + isqrt)/(2*isqrt)), signed, canonically encoded. Pinned in test_step80 (the floor-mean trap, the uniform row, the hand-checkable spread, the 2^20 row, the degenerate law, the 4x4 in-domain mirror hex 20c45f59...504c, op-bound vs softmax, the REAL serve_request acceptance + relu-where-layernorm 400). **HONEST SCOPE:** no experiment receipt CONSUMES a layernorm hop yet — the enforcement is pinned at the node door; the experiment wiring and the complete-model output verification are the remaining Priority 3 clauses, and **Q12 (NEW):** does the reviewer accept the certified-domain bound (|s| < 2^32, degenerate -> zeros) as the right interim law, or must the op wait for arbitrary-precision inputs before any experiment consumes it?
- **DEF-434 (P16, the LayerNorm CORRECTION — the second external audit's mathematical finding owned):** the audit was right — the v1 normalizer sqrt(SS + n) was missing the per-row division (a custom row normalization, not LayerNorm). v2 restores the conventional algebra y_i = delta_i/sqrt(SS/n + eps) exactly (out_i = round_half_up(2^15*delta_i*n*2^16 / isqrt(n*den*2^32)), the 2^32-precision root killing the small-denominator floor bias), the commitment domain bumped to /v2, the audit's own example answered ([10,0,0,0] -> 1.565 = 7/sqrt(22), not v1's 0.875), the float64 relation measured (<= 1 LSB over 200 transformer-width rows; tiny rows deviate more — the integer mean's rounding — disclosed). Also owned in the same pass: the ProofMetrics struct/wire conflation (both fields now named and carried), the work-id-after-admission fix, the ASan+UBSan-clean parser suite, and the libFuzzer harness (HSMA_BUILD_FUZZERS). **Q13 (NEW):** the v2 law is the affine-free conventional form; when per-model gamma/beta are needed they must ride the MODEL COMMITMENT (a signed affine layer inside DEF-427's model law) — does the reviewer agree that is the right home, or should an affine variant be a sixth op?

## 4. Conformance entry points (what already pins the current law)

| Law | Conformance | Live receipt |
|-----|-------------|--------------|
| API contract (auth, bands, field swap, ingestion) | `conformance/test_step73*.cpp` over the REAL `serve_request` | receipts 65/64 |
| Content identity + 409 gate + pool dupes | `conformance/test_step74*.cpp` | `receipt_trivial_mutation_probe.json` (the 90% finding), dup probes |
| Demand law (identities, registration, strict matrix) | `conformance/test_step75*.cpp` incl. hardcoded Python-mirror fixtures | `receipt_p12_demand_policy.json` (FARMING CLOSED) |
| Chain + shape laws (DEF-428/429) | `conformance/test_step76*.cpp` incl. Python-mirror op-commitment fixtures | `receipt_complete_model_v2.json` (chain-isolation probe), `receipt_attention_path.json` |
| Registry bounds (DEF-430, P14) | `conformance/test_step77*.cpp` (eligibility/cap/quota/retention, REAL serve_request) | `receipt_worker_verifier_split.json` + the /verifier chain_bounds counters |
| Certified softmax (DEF-431, P14) | `conformance/test_step78*.cpp` incl. the certified-table Python mirrors | `receipt_attention_path.json` (G7/G9: the node-enforced softmax hop + op confusion) |
| Worker/verifier split (CA-R405, P14) | `include/hsma/proofserde.hpp` (fail-closed parse) + `tools/claim_worker.cpp` | `receipt_worker_verifier_split.json` (gemm_ms=0/prove_ms=0 at the verifier) |
| Parser transcript law (DEF-432, P15) | `conformance/test_step79*.cpp` (the fuzz wall) | `receipt_fleet_rehearsal.json` F6 (the live attack survived) |
| Fleet rehearsal (P15) | `examples/pouw_experiment/fleet_rehearsal.py` | `receipt_fleet_rehearsal.json` (T3 measured, registry locality measured, queue bound live) |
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
7. **Nonlinear hops** — NARROWED AT P14 (DEF-431): the softmax hop is NODE-ENFORCED (the certified quantized-softmax law, stated per Q7 and pinned in test_step78; the attention receipt's G9 probes the op confusion). REMAINING: LayerNorm, GELU, RMSNorm, rotary embeddings and any other nonlinear op stay client-pinned and disclosed; each future op must state its integer law before implementation.
8. **The chain registry was unbounded** — OWNED AT P14 (DEF-430, review question Q5): commitment-follows-credit + cap + per-epoch quota + optional retention, all loud refusals with /verifier counters. The fleet-path questions Q5.1/Q5.2/Q8/Q9 (5.6) are the reviewer's to answer before 5.1-5.4 land.
9. **External-proof settlement** — NEW AT P14 (CA-R405): under --verify-mode external-proof the settled result rests on the sum-check's soundness (<= 2(n-1)/p), not on verifier recomputation — threat-model residual #7 states it; one host, two processes (the two-PHYSICAL-machine run stays owned).

## 6. What HSMA asks of the reviewer (the concrete deliverable)

1. Attack the 5.1-5.4 payloads/invariants in section 3 — malleability, migration, empty-set, dispute.
2. Answer Q1-Q4 explicitly (agree/disagree with the designed answers; the register records the outcome either way).
3. Answer the P14 questions: Q5.1/Q5.2 (the DEF-430 bounds on the fleet path), Q7.1 (the softmax house law + the drift boundary), Q8/Q9 (the external-proof soundness boundary and its graph propagation).
4. Answer the P15 questions: Q10 (the exact-length law and its versioning for future transcript formats), Q11 (loud T3 measurement as the interim fleet law).
5. Name anything in sections 2, 3, and 5.5-5.7 whose threat model is WRONG (not just incomplete).
6. Judge whether `cid_v2`'s dataset exclusion (CA-R397) survives 5.3's header commitment.

The project's commitment: every review finding lands in `docs/DECISIONS.md` as DEF-*/CA-* with evidence, fix, and a generalizable law — the same treatment every external review has received since P7. No consensus/decree/header rule changes land before this review's outcome is recorded.
