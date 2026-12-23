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
| M2 | Independent machines can verify each other, and the network can prevent duplicate economic credit across nodes | **In progress** — same-host rehearsal passed; real two-host run pending; cross-node dedup DESIGNED here (§5), not built |
| M3 | Real customers have a reason to submit AI workloads, and the network can reward useful computation sustainably | **Not started** — this document is the design precondition (§3, §4) |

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

> **P0 (today):** reward any verified, never-before-settled content.
> **P1 (proposed):** reward verified content that binds to a REGISTERED MODEL
> commitment (§3) — arbitrary GEMM earns zero.
> **P2 (proposed):** reward verified content that binds to a registered model
> AND a provenanced input batch (§4) — model-linked but demand-free batches
> (e.g. random images inside a committed dataset) earn a bounded share or
> nothing, per policy.
> **P3 (design space):** reward content that binds to an AUTHENTICATED
> REQUEST from outside the network (a customer, a task queue, an oracle).

Each stage is a LOUD protocol change: designed in a document like this one,
pinned by conformance tests, receipted by a live experiment, and never shipped
silently. That is the DEF-426 discipline.

## 3. P1 — registered model commitment (what "useful AI work" minimally means)

The existing `/register_model` endpoint is synthetic dev bytes — the Dec-2026
receipt honestly recorded "model_registration: NOT claimed". P1 makes it real
in five properties:

1. **Model identity.** `model_id = SHA256("HSMA/POUW/MODEL/v1" || le32(arch) ||
   model_bytes)` — domain-separated like the content law; arch encodes layer
   shapes so two models differing only in weights cannot collide.
2. **Registration requires stake.** A model is registered by a BONDED member
   (the stake law already exists: `include/hsma/econ/stake.hpp`). The registrar
   stakes a bond on the model's honesty; junk registrations are slashable
   policy, not free rides. This is the Sybil bound for model spam.
3. **Workload binding.** A claim carries `model_id` alongside `ic`. The
   content identity EXTENDS (a v2 law, deployed behind the existing v1 domain
   tag so old receipts stay interpretable):
   `cid_v2 = SHA256("HSMA/POUW/WORK-CONTENT/v2" || le32(n) || ic || model_id)`.
   Claims without a registered model_id settle 0 under P1. NOTE: this changes
   the claim-decree payload — it is consensus-adjacent and MUST follow the
   fleet-upgrade path in `POUW_THREAT_MODEL.md` §5, not a silent patch.
4. **The model must actually compute the claim.** The GEMM must BE a layer of
   the registered model applied to the input batch: for the trained dense-net
   pattern, `a` = quantized weights of the registered model, `b` = input
   activations. Verification already re-computes C = A x B; the NEW part is
   binding A to the registered weights (the verifier fetches the model
   commitment from the registry and checks `ic(a) == registry weights hash`
   for the declared layer). This is checkable at the pool audit with no new
   cryptography — it is a hash equality against a registry entry.
5. **What it kills.** Random-matrix farming dies immediately: no registered
   model, no credit. One-element-mutation farming does NOT die at P1 (the
   mutation rides the same registered weights) — that is P2's problem, and the
   probe is the regression that proves whatever P2 ships actually works.

## 4. P2 — workload provenance (binding the INPUT side to demand)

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
- **Option B — dataset commitment (ADOPT for P2).** A registered model
  registers with a committed INPUT SOURCE: a dataset hash (e.g. the digits
  test split), a stream definition, or a task feed. A claim's input batch must
  carry provenance: (dataset_id, batch_index/offset, batch_commitment). The
  verifier checks batch_commitment against dataset_id's committed content at
  the given index — pure hashing, no new crypto. Legitimate repeated inference
  (same model, next batch of real inputs) is untouched BY CONSTRUCTION — it is
  exactly the 30-claim experiment's pattern with the batch indices declared.
  Manufacturing new inputs now requires manufacturing new DATASET content
  outside the committed source — which is either real data (demand) or
  registered as its own (probably worthless) model.
- **Option C — authenticated requester (P3, design space).** A signature from
  a key held OUTSIDE the producing node — a customer, an operator's scheduler,
  a task oracle — on (model_id, dataset_id, batch window). Strongest, but
  requires the network to have participants who actually request work. Do not
  design further until M2/M3 reality exists; noted here so the decree payload
  upgrade (§5) leaves room for it.

Reward policy under P2 (explicit, so the operator can decide):
- Same model + committed dataset + new batch window → full credit (the
  legitimate case; the 30-claim experiment is the standing proof).
- Same model + same batch window re-submitted → 0 (the content law already
  does this; provenance makes it derivable from the decree payload itself).
- Same model + batch windows OUTSIDE any committed dataset → 0 under strict
  policy, or a diminished-credit tier (e.g. 1/8 weight) if the operator wants
  an exploration allowance. THE OPERATOR DECIDES; this document deliberately
  does not pick the constant.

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

- It does not change any rule. Every stage above is a future, loud,
  test-pinned change.
- It does not pick P2's diminished-credit constant, P3's requester format, or
  any token/economics parameter. Those need M2 evidence first.
- It does not claim the network resists farming today. It does not: the probe
  receipt shows it does not. What today's network DOES resist — with tests and
  live receipts — is exact-duplicate farming, cross-epoch replay (process
  lifetime), and paperwork-only re-credits. The gap between that and "useful"
  is now measured, documented, and owned here.

## 7. Evidence index

| What | Where |
|---|---|
| The farming probe (audit's Part B test) | `examples/pouw_experiment/trivial_mutation_probe.py` |
| Its live receipt (9 mutations × 0.0237% → full credit) | `examples/pouw_experiment/receipts/receipt_trivial_mutation_probe.json` |
| Exact-duplicate resistance (the working part) | `conformance/test_step74_duplicate_work.cpp`, DEF-426 |
| Threat model (T1-T4, residual exposure) | `docs/POUW_THREAT_MODEL.md` |
| Two-operator test procedure | `docs/TWO_MACHINE_TEST.md` |
| Node-local registry scope (the audit's point 2, in-code) | `include/hsma/explorer.hpp:150-154` |
