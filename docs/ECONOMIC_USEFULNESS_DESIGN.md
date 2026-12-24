# HSMA Economic Usefulness Design — what the network promises to reward, and the cross-node accounting rule that must precede any reward

Status: DESIGN ONLY. Nothing in this document is implemented by the current
commit. No consensus rule, reward rule, or cryptographic core is changed here.
This document exists because the Dec-2026 external audit (ChatGPT) required it
in two places:

> "Part B — design the economic usefulness rule: Decide what qualifies as
>  useful AI work. Decide whether arbitrary GEMM submissions earn anything.
>  Define model registration and workload provenance. Test whether trivial
>  input changes can manufacture rewards. Design cross-node content
>  deduplication before real economic rewards."

and:

> "don't introduce a token or financial reward system until the network-wide
>  accounting rule is designed. Otherwise, you risk building an economic
>  system on top of incomplete duplicate protection."

Empirical input: `examples/pouw_experiment/trivial_mutation_probe.py` and its
receipt answer the audit's "test whether trivial input changes can manufacture
rewards" question on a live node. The probe submits 1 base workload plus 9
mutations, each differing from the base by EXACTLY ONE 32-byte field element
of one operand (1 of 4,225 elements = 0.0237%), under fresh work ids — and all
10 claims settle at full credit (n^3 = 274,625 MACs each). The DEF-426 content
law is functioning exactly as designed; every mutation IS a distinct content
identity. The result is the audit's thesis, measured:

```
unique computation != useful AI computation
```

This is an ECONOMICS gap, not a cryptography or dedup defect. SHA-256 cannot
tell a farmed mutation from a demanded inference; only a demand rule can.

---

## 1. The three-milestone framing (the audit's own words, adopted)

| Milestone | Definition | Status |
|---|---|---|
| M1 | A node accepts external matrix workloads, verifies their computation, folds claims and records settlement while resisting exact duplicate submissions during its process lifetime | **Done** (DEF-426, commit ff04ae6; conformance test_step74; live probe G7) |
| M2 | Independent machines can verify each other, and the network can prevent duplicate economic credit across nodes | **In progress** — same-host rehearsal v2 passed (B1–B5); real two-host run pending; cross-node dedup DESIGNED here (§5), not built |
| M3 | Real customers have a reason to submit AI workloads, and the network can reward useful computation sustainably | **P1/P2 IMPLEMENTED at the work layer** (DEF-427, `include/hsma/usefuldemand.hpp`, `--demand-policy strict`); P3 not started — this document's §3/§4 define the semantics |

Guardrail (audit's instruction, adopted verbatim): no token, no financial
reward, no fleet-level security claim until M2's accounting rule is built and
multi-operator adversarial testing has passed.

## 2. What the network promises to reward — the honest current answer

Today's settled promise, as the code actually behaves:

- The network rewards **verified GEMM content**: any (n, A, B) in the claim
  band 65..256 whose proof verifies, whose shape the weight law accepts, and
  whose canonical identity has never settled — earns `n^3` MACs of useful-work
  weight. Nothing in the current law asks WHERE the matrices came from, WHICH
  model they serve, or whether anyone DEMANDED the computation.
- That is a **supply-side-only** promise. It was the right first promise: it
  made verification and duplicate resistance tractable. The probe receipt
  shows exactly what it leaves on the table: demand-free computation earns
  identically to demanded computation.

The design goal is NOT to weaken verification. It is to narrow the promise in
stages, each stage independently testable:

> **P0 (today, `--demand-policy open` — the default):** reward any verified, never-before-settled content.
> **P1+P2 (IMPLEMENTED, `--demand-policy strict`):** reward verified content that binds to a REGISTERED MODEL (P1) AND a PROVENANCED input batch (P2) — arbitrary GEMM and provenance-less mutations earn ZERO, loudly.
> **P3 (design space):** reward content that binds to an AUTHENTICATED REQUEST from outside the network (a customer, a task queue, an oracle).

P1+P2 shipped as ONE loud node flag (`--demand-policy strict|open`, default open) so the staged rollout is observable and reversible: the boot log announces the policy, the `/api` state and every submit receipt carry it, and the settlement log names WHICH reason paid zero. Nothing was changed silently. The conformance pins live in `conformance/test_step75_demand_policy.cpp`; the live proof is `examples/pouw_experiment/p12_demand_experiment.py` + its receipt (FARMING CLOSED, all 5 gates PASS).

## 3. P1 — registered model commitment (what "useful AI work" minimally means) — IMPLEMENTED

The five properties, as shipped (`include/hsma/usefuldemand.hpp`, DEF-427):

1. **Model identity.** `model_cid = SHA256("HSMA/POUW/MODEL/v1" || le32(n) || a_bytes)` — domain-separated, content-addressed: the weights bytes ARE the identity. Registration is IDEMPOTENT on content (the same weights re-registered return the same cid). Pure sha256 + LE — the pure-Python mirror is one line and `test_step75` S1 pins hardcoded cross-language fixtures.
2. **Registration stake — DEFERRED (P1.5, the honest scope).** The stake-bond
   requirement is NOT implemented this stage: the explorer API has no
   member-identity layer to bond against, so registration is Sybil-open. What
   a registration PROVES: the weights bytes are bound to the cid and were
   known to the registrar. What it does NOT prove: the model is real, trained,
   demanded, or that the registrar is accountable. Stated here AND in the
   registration response's `honest_scope` field — the audit's "define what it
   proves and what it does not prove", enforced in the API surface itself.
3. **Workload binding.** A claim carries `model_cid` (64-hex, distinct from
   the Phase-6.20 u64 `model_id` mcommit path, which is untouched). The
   content identity EXTENDS as designed:
   `cid_v2 = SHA256("HSMA/POUW/WORK-CONTENT/v2" || le32(n) || ic || model_cid)`.
   Claims without a registered model_cid settle 0 under strict. NOTE: the
   decree payload is UNCHANGED — the binding lives at the work layer (submit
   gate + settlement classification), exactly the layer DEF-426 used, so the
   claim-decree/epoch-commitment/agreement-gate changes stay with the 5.1-5.4
   fleet path pending independent review.
4. **The model must actually compute the claim.** The GEMM must BE the
   registered layer applied to the input batch: field 'a' = the registered
   weights (hash equality above), field 'b' = the input activations, C = a x b
   as the node already proves. The check runs at the SUBMIT gate (fail-closed
   400, no work id consumed) AND is RE-DERIVED at the settlement site from the
   verifier-held bytes — the paperwork is never trusted on its own.
5. **What it kills.** Random-matrix farming and model-unrelated workloads
   settle 0 (USEFULNESS_UNBOUND) under strict — measured live (the p12
   receipt's F3). One-element mutations do NOT die at P1 (they ride the same
   registered weights) — that is P2, and the p12 receipt's F2 is the live
   proof the P2 law kills them.

## 4. P2 — workload provenance (binding the INPUT side to demand) — IMPLEMENTED

The audit listed four farming shapes: random matrices (dead at P1), matrices
with one element changed, artificial workloads unrelated to a real model
(dead at P1), and "repeatedly modified inputs designed only to generate new
content identities" (alive at P1 — the probe's exact attack).

Design options considered, and the honest verdict on each:

- **Option A — similarity/distance metrics (REJECT).** Reward only inputs
  farther than X% Hamming distance from previously settled inputs, or cap
  near-duplicates. REJECTED: an attacker mutates 50% of elements randomly and
  passes any threshold; every threshold creates an arms race; similarity
  metrics measure the ATTACKER's cost, not the NETWORK's utility. The audit's
  framing is correct — the distinction that matters is WHO asked, not HOW
  DIFFERENT the bytes are.
- **Option B — dataset commitment (ADOPTED + IMPLEMENTED for P2).** The registry law
  (`dataset_cid = SHA256("HSMA/POUW/DATASET/v1" || le32(n) || le64(count) ||
  concat(batch_cid))`, `batch_cid = SHA256("HSMA/POUW/BATCH/v1" || b_bytes)`)
  REQUIRES distinct batch commitments — duplicate batches would let identical
  input bytes buy fresh provenance at multiple indices (the index-replay
  hole; rejected 400 at registration, pinned in test_step75). A claim's input
  batch carries provenance: (dataset_cid, batch_index); the check is hash
  equality at the stated index — submit gate AND settlement re-derivation.
  Legitimate repeated inference (same model, next batch of real inputs) is
  untouched BY CONSTRUCTION — it is exactly the experiment's pattern with the
  batch indices declared. Manufacturing new inputs now requires manufacturing
  new DATASET content outside the committed source — which is either real
  data (demand) or registered as its own (equally worthless) model. What a
  dataset commitment does NOT prove: that the list is valuable demand (a
  Sybil can register a garbage dataset — P3's problem), that the batch was
  requested by anyone.
- **Option B.1 — the identity law (the subtle one, shipped).**
  `cid_v2 = SHA256("HSMA/POUW/WORK-CONTENT/v2" || le32(n) || ic || model_cid)`
  — the dataset_cid is DELIBERATELY EXCLUDED. The dataset is the provenance
  EVIDENCE, not the identity: the same (n, A, B, model) bytes are ONE
  computation no matter which dataset claims them, so re-provenancing
  identical bytes through a second dataset cannot mint a fresh identity.
  This exact attack was probed LIVE (a second dataset with the same batches
  at rotated indices, then claim-1's bytes through it → 409 with the same v2
  identity — the p12 receipt's re-provenancing probe).
- **Option C — authenticated requester (P3, design space).** A signature from
  a key held OUTSIDE the producing node — a customer, an operator's scheduler,
  a task oracle — on (model_id, dataset_id, batch window). Strongest, but
  requires the network to have participants who actually request work. Do not
  design further until M2/M3 reality exists; noted here so the decree payload
  upgrade (§5) leaves room for it.

Reward policy under P2 (as shipped — the strict policy is the strict reading;
the constants stay with the operator via the policy flag, not hardcoded):
- Same model + committed dataset + new batch window → full credit (the
  legitimate case; the p12 receipt settles 10/10 such claims live).
- Same model + same batch window re-submitted → 0 (the content laws — v1 for
  raw bytes, v2 for model-bound bytes — already do this).
- Same model + batch windows OUTSIDE any committed dataset → 0 under strict
  (shipped, measured: the p12 receipt's F2). A diminished-credit exploration
  tier remains an OPERATOR DECISION this design deliberately does not pick.

**The derived-dataset pattern (P12, measured live).** The complete-model run
(`complete_model_experiment.py`, `receipt_complete_model.json`) registers a
SECOND dataset whose batches are not raw data but DERIVED activations: the
elementwise ReLU of the layer-1 claim's NODE-VERIFIED output matrix. The P2
law binds it unchanged — the dataset commitment proves the layer-2 claim's
input equals the committed derived batch, which is exactly the chain-input
identity the multi-layer story needs. What it proves: a tampered or invented
layer-2 input is a hard 400 (probed live — one flipped byte, no work id
consumed) and the wrong-model paperwork fails closed (400). What it does NOT
prove: that the submitter actually RAN layer 1 — the chain equality
(b2 == relu(verified C1)) is pinned client-side in the receipt; node-side
chain enforcement is the 5.x protocol step, review-gated
(docs/PROTOCOL_REVIEW_PACKET.md), and recorded as threat-model residual #5.

## 5. The cross-node accounting rule (M2's dedup, extending POUW_THREAT_MODEL §5)

The audit's central remaining weakness: `g_content_settled` is node-local.
Restart clears it; two nodes credit the same content independently. The rule
the network must adopt BEFORE any reward exists:

- **Phase 5.1 — cid into the decree payload.** Claim-decree payload today:
  `[claim_id(32)][work_id(8)][n(2)][0xC1]` (epoch_node.cpp fold site). Add
  `cid(32)`. The accumulator makes it tamper-evident; every node then sees
  WHAT content settled, not merely THAT something settled. This is the single
  highest-leverage change and the prerequisite for every later phase. It
  touches the decree payload = cryptographic-core adjacent: it ships ONLY
  through the documented loud-change path with conformance pins and a receipt.
- **Phase 5.2 — boot-time registry rebuild.** On node start, replay the
  claim-decree history from the accumulator into `g_content_settled`. Kills
  the restart window (threat model §4 item 1) without any new protocol: the
  history already exists, it just lacks the cid (5.1 fixes that).
- **Phase 5.3 — epoch-header content commitment.** The settlement tail gains a
  commitment over the epoch's settled cids (a Merkle root or the existing
  digest law's extension). The digest-agreement gate (`usefulwork.hpp`
  `settle_permitted`) then rejects an epoch whose content root includes a cid
  a counterparty node has already seen settled ELSEWHERE. First-settled wins;
  the duplicate becomes an economics event (`content_dupes`), reported, never
  silent — the same reporting discipline DEF-426 set at the pool level.
- **Phase 5.4 — network-wide once-only.** With 5.1-5.3, a cid settles once per
  the network's agreed window (per epoch first; a global ledger window is an
  M3 concern). T3 (cross-node double-count) and T4 (Sybil operators claiming
  the same work) both collapse into this single rule.

Sequencing discipline (the audit's "first establish what the network promises
to reward", adopted): 5.1 → 5.2 → two-host two-operator test
(`TWO_MACHINE_TEST.md`) → 5.3 → 5.4 → only then any reward/token discussion.
P1/P2 model-provenance stages are INDEPENDENT of 5.1-5.4 and can proceed in
parallel after 5.1, since both need the decree payload extended anyway.

## 6. What this document deliberately does NOT do

- The P1/P2 stages ARE implemented now (DEF-427) — but as a LOUD, flag-gated,
  test-pinned, receipt-proven work-layer change with the exact discipline this
  document prescribed. What remains unimplemented: the stake-bond registration
  requirement (P1.5 — needs the member-identity layer), P3 authenticated
  demand, and the 5.1-5.4 cross-node fleet path (needs independent protocol
  review per the audit's instruction).
- It does not pick P2's diminished-credit constant, P3's requester format, or
  any token/economics parameter. Those need M2 evidence first.
- It does not claim fleet-level security or cross-node dedup. What the network
  resists TODAY — with tests and live receipts — under the open policy:
  exact-duplicate farming, cross-epoch replay (process lifetime), paperwork-only
  re-credits; and ADDITIONALLY under the strict policy: mutation farming,
  random-GEMM farming, provenance forgery (400 at the door), and
  re-provenancing identity replay (409, dataset excluded from the identity).
  What it still does NOT resist: Sybil model/dataset registration (a garbage
  dataset proves nothing about demand — P3), cross-node double-count, restart
  windows. Measured, documented, owned — not blurred.

## 7. Evidence index

| What | Where |
|---|---|
| The farming probe (audit's Part B test, OPEN policy) | `examples/pouw_experiment/trivial_mutation_probe.py` |
| Its live receipt (9 mutations × 0.0237% → full credit) | `examples/pouw_experiment/receipts/receipt_trivial_mutation_probe.json` |
| The P1/P2 live experiment (strict policy) | `examples/pouw_experiment/p12_demand_experiment.py` |
| Its live receipt (FARMING CLOSED — 5/5 gates PASS) | `examples/pouw_experiment/receipts/receipt_p12_demand_policy.json` |
| The COMPLETE-MODEL run (P12: both layers proven, derived-dataset chain, tamper/dup/wrong-model probes) | `examples/pouw_experiment/complete_model_experiment.py` + `receipts/receipt_complete_model.json` |
| The measured verification economics (n = 65/96/128; field arithmetic, not FP) | `examples/pouw_experiment/pouw_benchmark.py` + `receipts/receipt_pouw_benchmark.json` |
| The P1/P2 law + identities (Python-mirrorable) | `include/hsma/usefuldemand.hpp` |
| Conformance (fail-closed, cross-language fixtures) | `conformance/test_step75_demand_policy.cpp` |
| Exact-duplicate resistance (the working part) | `conformance/test_step74_duplicate_work.cpp`, DEF-426 |
| Threat model (T1-T5, residual exposure incl. client-pinned chain enforcement) | `docs/POUW_THREAT_MODEL.md` |
| The independent protocol reviewer's packet (5.1-5.4, Q1-Q4) | `docs/PROTOCOL_REVIEW_PACKET.md` |
| Honest landscape positioning (Bittensor/Golem/Render/Flux/zkML) | `docs/POUW_COMPARATIVE_ANALYSIS.md` |
| Two-operator test procedure | `docs/TWO_MACHINE_TEST.md` |
| Node-local registry scope (the audit's point 2, in-code) | `include/hsma/explorer.hpp` (the DEF-426/427 registry block) |
