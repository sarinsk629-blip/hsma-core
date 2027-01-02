# HSMA PoUW Threat Model — duplicate-work resistance and the honest scope of DEF-426

Status: implemented at commit P10 (see README phase table). Written in response to
the Dec-2026 external audit (ChatGPT) of the 30-claim inference experiment, whose
central question was:

> "Can the same computation be submitted repeatedly to earn useful-work credit
> repeatedly? ... Otherwise, an attacker could potentially submit identical
> matrices repeatedly and accumulate useful-work weight without providing new
> useful computation."

The audit's answer against the pre-DEF-426 code was YES, twice over. This
document records the attack, the fix, the residual exposure, and the test
evidence. No cryptographic core (proof system, accumulator, threshold committee)
was modified.

---

## 0. The external review of the proof path (2027-01-02): six attacks, their pre-fix state, their fixes

An outside AI review audited the proof path with compiled exploits against a snapshot of 2026-12-30.
Each attack below was re-run on the main branch of 2027-01-02 (`5d51b57`) BEFORE any fix; the
"pre-fix" column is what that run showed. Every attack is now a regression test in
`conformance/test_step91_external_review_attacks.cpp`, and every honest control in that file still
passes. Ledger entries: DEF-478 to DEF-483; laws CA-R444 to CA-R447.

| # | Attack | Pre-fix on `5d51b57` | Reach | Fix |
|---|---|---|---|---|
| 1 | Two output cells chosen to cancel under the challenge $\gamma$ | ACCEPTED through the real wire format | the node's external-proof settlement | DEF-478: both challenges derive from all three commitments |
| 2 | No matrix multiply: the $\gamma$-folded product in row 0, zeros elsewhere | ACCEPTED, 4,225 of 4,225 cells wrong, 274,625 MACs credited | the node's external-proof settlement | DEF-478 |
| 3 | A zero-round sum-check over a rank-1 stand-in | accepted by the library call; refused by the wire parser | not reachable through the node | DEF-479: the transcript's shape is dictated by the dimensions |
| 4 | Two weight vectors, one Pedersen registration commitment (public discrete logs) | COLLISION | the epoch-header commitment chain; no node-level exploit found (the header also carries the opening and a hash link every node recomputes) | DEF-480: hash-to-curve bases with unknown discrete logs |
| 5 | A sharded proof with 1 of 16 blocks proven | ACCEPTED | tests and a probe tool only | DEF-482: every grid cell exactly once |
| 6 | A registered model opened to any digest | ADMITTED | the node's optional declared-model gate (a label) | DEF-481: SHA-256 digest and hash commitment |

**What this changes about the earlier sections.** Sections 1 to 4 below record attacks on
*duplicate credit* — work paid more than once. They were never evidence that a *wrong* result
could not be paid: until DEF-478 it could, on any node that accepted delivered outputs. The
conformance suite pinned the attacks its authors had imagined; it did not imagine these. The
honest status of the proof path is: closed against every attack listed here, and reviewed by no
human cryptographer.

**Open after this fix, in the review's order:** a written soundness statement reviewed by a human
cryptographer; a review of the nonlinear layers and LogUp (their 61-bit field needs
extension-field challenges or an explicit error bound); then useful demand, cross-node duplicate
work and Sybil resistance.

## 1. The audited attacks and their exact pre-fix state

### T1 — duplicate credit via fresh work ids (the audit's primary attack)

Pre-fix law (`include/hsma/usefulwork.hpp`, the old `settle_claim`): the
once-only rule was keyed by `work_id` alone (`settled.count(work_id)`). The
input commitment `ic = SHA256(le(A)||le(B))` (explorer.hpp, ingestion) bound the
bytes but nothing consumed it for dedup: two submissions of the same `(n, A, B)`
under different work ids were two independent work records with two independent
settlements of full `n^3` MACs each.

Demonstrated in the wild: the experiment
`examples/pouw_experiment/hsma_inference_settlement_experiment.py` (commit
2c3cac6) submitted the SAME `a_hex`/`b_hex` 30 times and was credited 30 ×
274,625 = 8,238,750 MACs — the audit caught what the experiment accidentally
proved.

### T2 — cross-epoch replay (worse than the audit's estimate)

The once-only map itself was epoch-scoped: `reset_epoch_ceremony()`
(`tools/epoch_node.cpp`, the `g_useful_settled.clear()` at the DEF-422 block)
cleared it every epoch. Therefore even the SAME work id, replayed in a later
epoch, re-settled full credit. The audit asked about cross-work-id duplicates;
the code also allowed cross-epoch duplicates of the identical record.

### T3 — cross-node double-count (still OPEN, documented)

Settlement runs per node: each node keeps its own registry and its own epoch
weight. Two operators (or one operator with two nodes) submitting identical
matrices to different nodes each earn credit locally. Today's network is a solo
node (every receipt says so); the moment >1 settling node exists, this is the
dominant economic attack. Honest status: OPEN at the fleet level, mitigated by
detection (the pool audit's `content_dupes`) and scoped in §5.

### T4 — Sybil operators claiming the same work

The audit's "mechanism to prevent Sybil operators from claiming the same work
multiple times." With T3 open, N nodes each settling the same content is N×
credit to N identities. The stake law caps per-member voice
(`include/hsma/econ/stake.hpp` `cluster_cap = 100,000`,
`max_total_weight = 1,000,000`, `max_adversarial_bp = 2000`), which bounds the
damage per member but does not dedup the work. Status: OPEN pending the fleet
aggregation layer (§5).

### T5 — trivial-mutation farming (the audit's post-DEF-426 review, point 3)

The audit's follow-up review sharpened the question from "can the SAME
computation settle twice" (T1/T2, owned by DEF-426) to "does every DIFFERENT
computation DESERVE credit": random matrices, matrices with one element
changed, model-unrelated workloads, and repeatedly-modified inputs all have a
fresh canonical identity and all satisfy the shape/verification rules.

Measured, not assumed: `examples/pouw_experiment/trivial_mutation_probe.py`
submitted 1 base workload plus 9 mutations, each differing by EXACTLY ONE
32-byte element of one operand (0.0237% of field b) — all 10 claims settled
FULL credit (9 × 274,625 mutation MACs = 90% of the epoch's settled credit),
while the base bytes verbatim were rejected 409 by the same node. Receipt:
`examples/pouw_experiment/receipts/receipt_trivial_mutation_probe.json`.

Verdict: `unique computation != useful AI computation`. The content law is
correct and complete for what it claims (identity dedup); the gap is the
economic usefulness rule. Status: **MITIGATED under the strict demand policy**
(DEF-427, `include/hsma/usefuldemand.hpp`, `--demand-policy strict` — P1
registered-model binding + P2 dataset provenance, designed in
`docs/ECONOMIC_USEFULNESS_DESIGN.md` §3/§4 and MEASURED CLOSED by
`examples/pouw_experiment/p12_demand_experiment.py` + its receipt: the same
farming shapes that earned 90% of an epoch's credit under the open policy
settle ZERO with the reason named, while 10/10 legitimate provenanced claims
settle full). Residual under strict: registration is Sybil-open (a garbage
model/dataset proves nothing about demand — the P1.5 identity/bond step and
P3 authenticated demand are the owned path), and the registry scope is still
node-local (T3). Under the DEFAULT open policy the attack REMAINS OPEN — the
policy is a loud, documented flag, not a silent rule change.

### Attacks OUT of this document's scope (already owned elsewhere)

- Proof forgery / shape inflation / truncation: `pouw.hpp` shape_ok, the
  Fiat–Shamir dims binding (DEF-411), v3 output registration (P7).
- Input tampering post-ingestion: the swap gate re-derives `ic` before proving
  (`tools/epoch_node.cpp` work loop; DEF-315/DEF-374).
- Result substitution: v3 registers the output (P7, test_step71).
- Mempool-layer replay: 112-of-224 threshold envelopes, O(1) dedup (P3).

---

## 2. The fix: DEF-426, the content law

### The canonical workload identity

```
cid = SHA256( "HSMA/POUW/WORK-CONTENT/v1" || le32(n) || ic )
ic  = SHA256( le(A) || le(B) )            # bound at ingestion
```

- `ic` binds the exact input bytes, `n` binds the shape. `work_id`, submitter,
  node identity and epoch are EXCLUDED on purpose: two submissions with the same
  cid are the same computation wherever and whenever they arrive.
- Implementation: `include/hsma/usefulwork.hpp:92` `content_identity()` —
  float-free, allocation-free, the same `digest::sha256` the claim identity
  uses. The pure-Python auditor mirror is one line
  (`hashlib.sha256(b"HSMA/POUW/WORK-CONTENT/v1" + n.to_bytes(4,"little") + ic)`)
  and the conformance test pins both against each other with hardcoded fixture
  digests.

### Enforcement at three layers

| Layer | Site | Behavior on duplicate |
|---|---|---|
| Submit gate | `include/hsma/explorer.hpp:641-670` (409 handler); registry `g_content_settled` at :154; in-flight scan `inflight_duplicate()` at :159 | `409 Conflict` with `error: duplicate_work` (already settled — names the first work_id) or `duplicate_inflight` (same content queued). The node does not re-run a computation whose result it already holds; no work id is consumed. |
| Settlement law | `include/hsma/usefulwork.hpp:114-129` (composed `settle_claim`), called at `tools/epoch_node.cpp:1483` | The content settles ONCE, process-persistently; duplicates settle 0 and the log says WHICH reason (`DUPLICATE CONTENT (identity already settled by work_id N)` vs replayed work id) — never silently zero. A FAILED proof does not burn the identity (retry stays possible). The registry deliberately survives `reset_epoch_ceremony()` (`tools/epoch_node.cpp:425-432` documents why) — that clearing was attack T2. |
| Pool audit | `include/hsma/verifier.hpp:163-174, 200-204, 221-222` (`PoolOutcome.content_dupes`), wired to the `/verifier` receipt (`include/hsma/explorer.hpp:841,858`) | Every claim's cid is re-derived from the pool snapshots; repeats are counted and REPORTED (`content_dupes` in the receipt JSON and the node log). A duplicate is an economics event, not a forgery: it does not fail the pool's honesty verdict, and it is never silent. |

### The repeated-inference policy (the audit's item 4)

Credit belongs to the CONTENT of the computation, not the paperwork:

1. Same model × NEW inputs → different `ic` → different cid → **full credit**.
   This is legitimate repeated inference and is now the canonical experiment
   pattern: the 30-claim inference run uses the same trained weights (field `a`)
   with 30 DISTINCT real-image batches (field `b`).
2. Same model × IDENTICAL inputs → same cid → **settled exactly once** (the
   first verified claim wins), everywhere, forever (process lifetime). The
   correct way to "re-run" is to re-fetch `/result/{id}` — the result is
   byte-identical, so re-running creates zero new utility.
3. Failed proofs never burn a cid (the identity is claimed at settlement, not at
   submission), so a client retry after a node-side failure is always possible.
4. Out-of-band shapes (n ≤ 64, n > 256) never touch the registry.

This policy is a LOUD protocol change: documented here, in the DEC register, in
both READMEs, pinned by `conformance/test_step74_duplicate_work.cpp`, and proven
live by the experiment's [3b/6] duplicate probe (resubmit → 409, with the
content identity cross-checked against the script's independent Python mirror).
No consensus or reward rule was changed silently.

---

## 3. Test cases (all in `conformance/test_step74_duplicate_work.cpp`, all green)

| # | Case | Attacks it kills |
|---|---|---|
| S1 | cid deterministic; differs on n; differs on ic; never zero digest; matches hardcoded pure-Python mirror fixtures (n=65/ic=00..1f, n=8/ic=ff..ff) | identity itself |
| S2 | first claim settles full; SAME bytes fresh work_id → 0; ledger unchanged; first work_id keeps credit; epoch map cleared + same work_id → 0 (T2); epoch map cleared + fresh work_id → 0 (T1); failed proof does not burn cid; retry settles; same weights + new inputs settle FULL each time; band law unchanged (n=64, n=257 → 0, registry untouched) | T1, T2 |
| S3 | REAL serve_request over a socketpair: fresh content queues (200, one item); identical in-flight → 409 `duplicate_inflight` naming the twin's work_id, NOTHING queued (no id consumed); after the settlement write, same bytes → 409 `duplicate_work` with `first_work_id`; the 409's cid matches the auditor's own derivation; fresh different content still queues | T1 (at the API) |
| S4 | pool with two claims, different work_ids, same content: `content_dupes == 1`, `tier1_ok == 2`, `pass == true` (reported, not silent, not a forgery); clean pool: `content_dupes == 0` | T3 detection |

Plus the live end-to-end proof in
`examples/pouw_experiment/hsma_inference_settlement_experiment.py` [3b/6]: the
audit's exact attack (resubmit claim 1's bytes under a fresh work id) is
replayed against the running node and must return 409 — verdict gate G7.

## 4. Residual exposure (the honest gaps, stated not blurred)

0. **Unique-but-useless computation (T5) — MITIGATED under the strict demand
   policy (DEF-427), OPEN under the default open policy.** The p12 receipt
   proves the strict law closes the measured farming shapes (mutations,
   random GEMM, re-provenancing) while the legitimate pattern pays full.
   Residual: Sybil registration (P1.5/P3) and the node-local registry scope
   (T3). Designed + implemented at the work layer; the decree-payload and
   epoch-commitment changes stay deferred (§5, independent review). The P12
   complete-model receipt extends the evidence to a TWO-LAYER chain: the
   layer-2 input (relu of the verified layer-1 output) is bound by the same
   P2 law — a tampered chain input is a hard 400 with no work id consumed.
1. **Restart window (T2 residual).** The content registry is process-lifetime.
   A node restart wipes it; the claim-decree history in the accumulator is the
   tamper-evident record of what settled, but the pre-DEF-426-style re-credit
   of a PRE-restart content is not blocked by the registry alone. Mitigation
   path (NOT implemented — would touch the decree payload = cryptographic-core
   adjacent): carry `ic` in the claim-decree payload so the registry can be
   rebuilt from the fold history at boot. Until then: restarts before a fleet
   launch, and the pool audit's cross-epoch sampling as the detective control.
   **MEASURED LIVE AT P18 (DEF-437):** a node PROCESS killed and restarted in
   its surviving namespaces with the same data dir accepted the SAME content
   again and credited it again (274,625 MACs twice) — only the API keys
   survive on disk. The window is a recorded observation now, not an inference.
   **NARROWED AT P19 (DEF-440, opt-in `--registry-law journal`, default volatile):** the node appends every settlement (content id + work id), every chain commitment and every remote mark to a hash-chained journal and replays it at boot (a torn tail is truncated and counted; a broken chain in a complete record refuses to boot). MEASURED on the isolated fleet (`receipts/receipt_registry_content.json`): after a SIGKILL of the node process the journal-law node REFUSES the already-settled content (409) and still verifies a relu child of the pre-crash chain parent; the DEFAULT volatile node, given the identical crash, credits the same content AGAIN (the control). The window therefore remains OPEN BY DEFAULT and is closed only for operators who opt in; the demand registrations (models/datasets) are still process memory.
2. **Cross-node double-count (T3) — OPEN.** Node-local registries do not see
   each other. Detection exists (pool `content_dupes`, and every node's submit
   gate rejects content it already settled — so a duplicate earns credit on at
   most the nodes that never saw it). The fleet-level fix needs the claim
   decree / epoch-header layer to carry content identities so settlement
   aggregates dedup fleet-wide; that is a consensus-layer change and is
   deliberately deferred (the audit's own instruction: do not modify the
   cryptographic core yet). **MEASURED LIVE AT P18 (DEF-437, the kernel-isolated
   fleet):** the same (n, a, b) submitted to two nodes in separate network and
   mount namespaces with separate keys was credited by BOTH (274,625 MACs
   each) — the boundary is now a recorded observation, not an inference.
   **NARROWED AT P19 (DEF-441, opt-in `--decree-law content`, default legacy):** the content id rides the claim decree (75 B), the settling node gossips the decree to its connected peers over the wire, and a content-law node that receives it marks the content settled-on-a-peer and REFUSES it locally. MEASURED on the isolated fleet: a content settled on the external-proof verifier was refused by the seed 1.0 s later (409 "settled on a peer"). Still open, stated: a SIMULTANEOUS submission to two nodes credited both in one run and one in another (timing — the law is asynchronous); a peer that reconnects after the settlement is not told (the decree is sent once); a legacy-law node folds the decree but does not mark; a decree is not authenticated by the settler (a peer could gossip a decree for content it never settled — packet Q15). The default law is unchanged, so T3 remains OPEN BY DEFAULT; the durable fleet-level fix stays with packet 5.3/5.4.
   **P20 (DEF-443/DEF-445):** the journal is FAIL-CLOSED — a full disk refuses credit (measured live: 22 credits, then refusal, then a retry that settles after the disk is healed), the durable record precedes the memory commit, and the journal compacts into one atomic snapshot. The content decree is BOUND (its digest covers its content), SIGNED by the settler's committee share and ATTRIBUTED (member, epoch, decree); a forged or unsigned decree sent into a node's P2P port was rejected and did NOT suppress the legitimate claim (measured, gate J10); peers that reconnect receive the recent decrees (store-and-forward). Still open and stated: a member key is Sybil-open (attribution names, it does not hold to account); the mark rests on the settler's word until the proof-carrying challenge-response exists; the simultaneous race is detected, not resolved (packet 5.4); the epoch-header weight is attributed to the transport (packet Q18).
   **P21 (DEF-450/451/452/453):** the P21 identity audit found that the P20 replay defence was a 256-entry FNV FIFO recorded BEFORE validation (256 junk messages flushed every honest fingerprint and a replayed signed decree folded again), that the decree named no epoch (it was folded into whatever epoch it arrived in), that the SIGNATURE WAS OPTIONAL (an unsigned decree from a peer with one accepted vote was attributed by the socket and marked content — the suppression attack the P20 gate did not cover because its sender had no vote identity), and that the signed preimage carried no domain tag. DEF-450 (`--decree-law content-v2`, opt-in) puts the tag, the epoch, the signer and the chain tip INSIDE the signature and refuses a stale-epoch, wrong-tip or unsigned decree before the pairing (measured live, gate J11: each refusal counted, no content marked, the named content settled); under BOTH content laws an unsigned decree is now unattributed. The settlement audit found a CRITICAL P20 regression: an early `return` made the epoch-completion block unreachable (`current_epoch` never advanced); fixed (DEF-451), and the fleet shows the clock ticking. The snapshot audit found an unchecked `write`/`link`/directory-fsync, a reopen failure that silently disabled the journal law (memory-only credit, double credit after restart) and a recovery that trusted a torn `.tmp` over a good `.prev`; fixed (DEF-452). `g_work_done` was unbounded (~6 MB per claim at n = 256); bounded (DEF-453). Still open and stated: member keys are Sybil-open (a signature names a slot); the proof-carrying challenge-response is not implemented; the race is detected, not resolved; stake and epoch counters are not journalled (packet Q21); the snapshot copy is not atomic with the journal lock (packet Q20); byte identity credits transposed operands under a new registration (packet Q22).
   **P22 (DEF-454..462) — the adversarial campaign, run on the P21 tree first:** (a) two partitioned nodes BOTH credit the same computation and both credits survive reconnection and a SIGKILL+restart of both — the credit is once-only PER NODE; the conflict was invisible (conflicts = 0) because both nodes allocate work_id 1 for their first claim and build byte-identical decrees that the byte dedup skipped; it is now DETECTED by content and transport (conflicts 1/1), not reverted. (b) content-v2 had never carried a decree between two nodes (the sender signed the 43-B legacy form; a 205-B wire; every receiver refused); fixed. (c) the chain-tip rule refused both decrees after a simultaneous settlement; it now accepts the current tip or its parent. (d) 1 of 4 identity manipulations earns a second full credit: the transposed operands. (e) the opt-in elected settler (`--settle-law elected`) makes both partitioned nodes refuse (0 credited) and a four-node barrier fleet credit nobody when the election names another seat — once-only per network at the cost of liveness (packet Q23). (f) the independent Python verifier accepted a coordinated forged output (DEF-457); fixed and made a permanent regression. (g) the wrong-output soundness bound was 16/p; it is 510/p at 256² (DEF-458). Still open: the credit is not reverted on a detected conflict; a sustained multi-key invalid-proof flood is not measured; member keys remain Sybil-open.
   **P23 (DEF-464..466) — the large-claim surface:** (a) the work band, the ingest cap and the proof parser's variable bound are now operator flags (`--claim-n-max` to 16,384, `--ingest-cap-mb`); a hostile transcript is still bounded (27 variables = n 16,384, the parser's memory bound), and the defaults are unchanged. (b) file delivery (`--large-claim-dir`) reads caller-named files: a path separator, `..`, a backslash, a name over 128 characters, a missing, wrong-size or non-canonical file and a mixed hex+file body are each a fail-closed 400 with no work id consumed (`test_step89`); the node reads the file ONCE at ingestion into the work record, so a file changed on disk after ingestion cannot change the claim (the tick re-checks the input commitment). The files are operator-local: a claim directory must not be writable by untrusted parties — stated, not enforced. (c) the CPU-fold opt-in above 256 means a testnet node can spend seconds in one fold (1.7 s at 2,048 on this host): heartbeat starvation at the raised band is an operator risk the band label names on every response; the fleet-verifiable rung stays 64. (d) the hardware SHA-256 path is a pure function equal to the portable path (same digest, same commitments); it adds no new trust assumption. (e) the proof size stays 2.7–3.6 KB across the band, so the proof channel does not grow with n.
3. **Sybil operators (T4) — bounded, not solved.** Stake caps bound per-member
   voice; the fleet aggregation of §5 must dedup content before credit.
4. **Above-rung claims are digest-tier.** For 64 < n ≤ 256 the tier-2 recompute
   runs only when the MAC budget allows (measured rung); the pool audit's
   identity tier still covers every claim, but recompute-based independence at
   the anchor band is the operator's own job until the GPU fleet cross-verifies.
5. **Layer-chain enforcement — MITIGATED NODE-SIDE at P13 (DEF-428); the P12
   boundary is CLOSED.** At P12 the chain equality (b2 == relu(verified C1))
   was CLIENT-pinned: the node enforced only the P2 provenance law, so a claim
   whose input happened to equal a committed derived batch was accepted even if
   the submitter never ran layer 1. P13 (DEF-428) moves the chain INTO the
   node: the parent's VERIFIED result is committed at settlement under the
   identity/relu/transpose ops, a child claim declares its edges
   (chain_a/chain_b + op), the submit gate re-derives each edge (unknown parent
   or mismatch = 400 naming the edge, no work id consumed) and the settlement
   re-derives from the verifier-held bytes (0 MACs, CHAIN_BROKEN, under BOTH
   demand policies). The isolation probe in receipt_complete_model_v2.json
   measures the delta: a forged layer-2 input whose provenance is VALID (its
   own Sybil-open dataset) is rejected 400 BY THE CHAIN LAW — DEF-428 is
   strictly stronger than the DEF-427 provenance law. The attention receipt
   extends the evidence to BOTH operand sides (transpose + identity edges) and
   to op confusion (relu declared where transpose was true -> 400).
   REMAINING (moved to residual #6): nonlinear derivations (softmax,
   LayerNorm) have NO node-side re-derivation — a hop through them is honestly
   client-pinned and disclosed in the receipt.
6. **Nonlinear hops: softmax is NOW NODE-ENFORCED (P14, DEF-431 — residual
   NARROWED to LayerNorm + other nonlinear ops).** The P13 boundary (the
   attention softmax client-pinned) is CLOSED for softmax: the certified
   quantized-softmax law (an EXACT integer law — CERT_EXP[k] =
   round(exp(-k)*2^32), d_i = max - s_i, round-half-up at scale 2^15; stated
   in usefulchain.hpp per Q7's law-first rule) is re-derived BY THE NODE from
   the verified S at settlement; the context claim declares the softmax edge
   and a client that submits different quantized bytes is refused 400
   (MISMATCH — the commitment is op-bound across identity/relu/transpose/
   softmax; pinned in test_step78, probed live in the P14 attention receipt
   G9). REMAINING OPEN: LayerNorm, GELU, RMSNorm, rotary embeddings and any
   other nonlinear op still have NO node-side re-derivation — a hop through
   them is honestly client-pinned and disclosed; each future op must state
   its integer law exactly as DEF-431 did BEFORE implementation (the Q7
   rule), and stays OUT of any security claim until it lands.
6b. **LayerNorm on BOTH axes is node-enforced (P15-P18, DEF-433 v2/DEF-434 +
   DEF-435); the AXIS of a hop is now a stated law (CA-R409).** The row-wise
   op ("layernorm", the DEF-434 conventional algebra) is re-derived by the
   node at settlement and committed (op-bound domain CHAIN-LAYERNORM/v2). At
   P18 HSMA found that in the model claim convention a ROW of the verified
   result is one FEATURE ACROSS THE BATCH, so the row-wise op is a
   batch-statistics normalization — the right formula on the wrong axis for a
   model (the P17 chain receipt is qualified accordingly). The per-sample op
   ("layernorm_sample": the same integer law on each COLUMN) is the
   conventional model LayerNorm; its affine form takes gamma/beta from the
   PARENT CLAIM'S MODEL commitment (model_cid_v2 binds them; the affine-free
   model of the same weights is a different model), is committed at
   settlement only when those parameters exist, and a child declaring the
   affine op against an affine-free parent is refused AFFINE_UNBOUND. Probes
   live in receipt_multilayer_inference.json: row-wise bytes declared
   per-sample -> 400 MISMATCH (the AXIS probe — a batch-axis normalization
   can never pass as a per-sample one), a tampered gamma -> 400 MISMATCH
   (the parameters are the model's, not the client's). Residual class NEW at
   P18: an op may be mathematically correct yet act on the wrong axis for
   the object it is named after — every future op states its axis (CA-R409),
   and GELU/RMSNorm/rotary stay client-side until each states its law.
7a. **The proof PARSER is an attack surface (P15, DEF-432 — the external
   review's CRITICAL finding, fixed).** The P14 parser resized its
   transcript vectors from the UNTRUSTED tnv before any shape check: a
   ~213-byte blob declaring tnv = 2^32-1 demanded ~687 GB of allocation and
   could OOM-kill the verifier (independently confirmed: resize
   value-initializes, so 128 GiB of zero-fill precedes the first claim
   byte; the trailing-byte check fired only after the allocations). THE
   FIX: the transcript rounds are DERIVED from the shape (tnv ==
   kdim(inner) <= 24), the degree is pinned to 2, the blob length is
   bounded before any allocation and then an EXACT pure function of the
   dims; the ingestion layer caps the blob at 1 MiB; the work queue is
   bounded (--queue-cap, named 429 QUEUE_FULL). Pinned in test_step79
   (the fuzz wall) and exercised against a LIVE fleet node in
   receipt_fleet_rehearsal.json (refused, claim FAILED, node kept serving).
7c. **External-proof settlement shifts integrity from recompute to the proof
   (P14, CA-R405 — stated, not blurred).** Under --verify-mode external-proof
   the verifier does NOT recompute the GEMM: the settled result is the
   WORKER's delivered C, bound by the v2 chain (commitment cross-checks, FS
   recompute, the sum-check identity, the at-point opening, the O(n^2)
   witness fold). A faked C that is not A x B survives only if the deviation
   polynomial zeroes at the FS challenges — probability <= (rows+cols-2)/p (DEF-458; the P1-17 text said 2(n-1)/p), the
   same soundness the sum-check has always claimed. The mode is a LOUD boot
   flag; "c"/"proof" on a recompute node is a 400, a claim without them on
   an external node is a 400, faucet work fails loudly (the verifier never
   becomes a worker silently). Honest boundaries: one host, two processes
   (two PHYSICAL machines stay owned); the verifier still receives the
   O(n^2) operand arrays (succinct no-submission binding = P1-22); the
   DEF-430 registry bounds (cap/quota/retention, commitment-follows-credit)
   bound the memory surface the Q5 review named — the bounds are loud
   refusals with /verifier counters, never silent drops.

## 5. The fleet upgrade path (design, not yet code)

1. Extend the claim-decree payload (currently
   `[claim_id(32)][work_id(8)][n(2)][0xC1]`, epoch_node.cpp fold site) with
   `cid(32)`. The accumulator makes it tamper-evident; the pool audit can then
   verify content-identity claims WITHOUT the work snapshot.
2. Settlement aggregate dedup: the epoch header's settlement tail
   (weight, claims) gains a content-identity commitment; a counterparty node
   recheck (the digest-agreement gate) rejects an epoch whose claim pool
   contains a cid it has already seen settled elsewhere.
3. Then — and only then — multiple independent operators (the two-machine test,
   `docs/TWO_MACHINE_TEST.md`) under adversarial traffic justify any
   fleet-level security claim.

## 6. Source reference index (post-fix line numbers)

| What | Where |
|---|---|
| `content_identity()` — the canonical identity | `include/hsma/usefulwork.hpp:92-105` |
| Primitive (per-epoch) credit law | `include/hsma/usefulwork.hpp:69-81` |
| Composed settlement law (content + credit) | `include/hsma/usefulwork.hpp:114-129` |
| Content registry (process-persistent) | `include/hsma/explorer.hpp:145-154` |
| In-flight duplicate scan | `include/hsma/explorer.hpp:159-163` |
| The 409 submit gate | `include/hsma/explorer.hpp:632-670` |
| Epoch-reset does NOT clear the registry | `tools/epoch_node.cpp:425-433` |
| Settlement call site + duplicate logging | `tools/epoch_node.cpp:1457-1505` |
| Pool `content_dupes` detection | `include/hsma/verifier.hpp:200-204, 221-222` |
| `/verifier` receipt carries `content_dupes` | `include/hsma/explorer.hpp:841, 858` |
| Conformance (fail-closed) | `conformance/test_step74_duplicate_work.cpp` |
| Live duplicate probe (experiment gate G7) | `examples/pouw_experiment/hsma_inference_settlement_experiment.py` [3b/6] |
| Trivial-mutation farming probe (T5 evidence, open policy) | `examples/pouw_experiment/trivial_mutation_probe.py` + its receipt |
| P1/P2 demand law (T5's mitigation) | `include/hsma/usefuldemand.hpp` (DEF-427) |
| P1/P2 live receipt (T5 closed under strict) | `examples/pouw_experiment/receipts/receipt_p12_demand_policy.json` |
| Economic usefulness design (T5's owned path) | `docs/ECONOMIC_USEFULNESS_DESIGN.md` |
| DEF-428 chain law (residual #5's fix) | `include/hsma/usefulchain.hpp` + `explorer.hpp` g_chain_commits |
| DEF-429 shape law (the semantic credit) | `include/hsma/usefulchain.hpp` + `usefulwork.hpp` tail_law_ok_v2 |
| P13 chain/shape conformance | `conformance/test_step76_chain_shape.cpp` |
| P13 complete-model receipt (chain-isolation probe) | `examples/pouw_experiment/receipts/receipt_complete_model_v2.json` |
| P13 separated proof economics | `examples/pouw_experiment/pouw_benchmark_v2.py` + its receipt |
| P13 attention path (residual #6 disclosed) | `examples/pouw_experiment/attention_experiment.py` + its receipt |
| DEF-430 registry bounds (Q5's fix: eligibility/cap/quota/retention) | `include/hsma/usefulchain.hpp` (chain_admission/chain_parent_eligible/edge_check) + the settlement site |
| P14 registry-bounds conformance | `conformance/test_step77_registry_bounds.cpp` |
| DEF-431 certified softmax (residual #6 narrowed) | `include/hsma/usefulchain.hpp` (CERT_EXP + softmax_row_bytes) |
| P14 softmax-law conformance | `conformance/test_step78_softmax_law.cpp` |
| CA-R405 worker/verifier split | `include/hsma/proofserde.hpp` + `tools/claim_worker.cpp` + `--verify-mode` |
| P14 split receipt | `examples/pouw_experiment/receipts/receipt_worker_verifier_split.json` |
| CA-R404 receipt provenance | `examples/pouw_experiment/provenance.py` (in every P14 receipt) |
| Stake law (caps, E+2) | `include/hsma/econ/stake.hpp` |
