# HSMA External PoUW Experiment — First Reproducible External Workload

Two beginner-friendly scripts that push the **first genuinely external AI-workload
data** through HSMA's PoUW submission API and independently verify the result.
The HSMA core (consensus, reward, proof, cryptography) is **not modified** — the
scripts are pure observers/clients of the node's documented HTTP surface.

## What runs

| Script | Dimension | What it proves |
|---|---|---|
| `hsma_pouw_experiment.py` | 64×64 (fleet band) | External data accepted → GemmProofV2 → self-verified → preimage retrievable → independent elementwise match |
| `hsma_settlement_experiment.py` | 65×65 (claim band, smallest rung) | Everything above **plus**: claim folds into the accumulator as a 0xC1 claim-decree and its measured MACs (65³ = 274,625) settle exactly once |
| `trivial_mutation_probe.py` | 65×65 × 10 claims (1 base + 9 single-element mutations = one epoch fold) | **The audit's Part B test, answered empirically (OPEN policy)**: 9 claims each differing from the base by EXACTLY ONE field element (0.0237% of one operand) earn FULL credit — measuring the honest gap `unique computation != useful AI computation` (the DEF-426 content law is working as designed; the gap is the ECONOMIC usefulness rule, owned in `docs/ECONOMIC_USEFULNESS_DESIGN.md`). Also re-proves the 409 duplicate rejection on the base bytes verbatim (control) |
| `p12_demand_experiment.py` | 65×65 × 13 claims (3 farming shapes + 10 legitimate = two epoch folds), node at `--demand-policy strict` | **The P1/P2 demand law, proven LIVE (DEF-427)**: the training law is IMPORTED from the 30-claim experiment (one law, not a copy); the model + a 10-batch REAL-digits dataset registered with node==Python-mirror cids; the farming shapes submitted FIRST (no hiding in a later epoch): a forged-provenance mutation → 400 (no work id), a provenance-less mutation → settles 0 USEFULNESS_UNPROVENANCED, a random unbound GEMM → settles 0 USEFULNESS_UNBOUND; then 10 legitimate provenanced claims (same trained weights × 10 DISTINCT real-image batches) → **10/10 FULL credit**; the duplicate AND the re-provenancing attack (same bytes through a second dataset at rotated indices) → 409 with the same v2 identity — the dataset is the EVIDENCE, not the identity. Verdict **FARMING CLOSED**, 5 fail-closed gates |
| `hsma_inference_settlement_experiment.py` | 65×65 × 30 claims (settlement band, 3 settlement-bearing epochs) | **GENUINE INFERENCE + DEF-426 duplicate-work resistance**: a dense net TRAINED in-run on the real scikit-learn `digits` dataset submits its int8-quantized first layer (field `a`, FIXED) × a **DISTINCT batch of 65 real test images per claim** (field `b` — 30 different inference batches, 30 different input commitments; the legitimate-repeated-inference pattern); every output element independently re-computed mod p AND linked back to the model's integer pre-activations; all claims settled exactly once with the exact MAC total; per-epoch pool receipts captured (explicitly passing); the **E+2 voice activation** observed per the stake law; and a **live DEF-426 probe**: re-submitting claim 1's exact bytes under a fresh work id is REJECTED 409 with the content identity matching the script's independent mirror. The verdict is FAIL-CLOSED over SEVEN gates (G1..G7) — the printed PASS requires every one of them |
| `complete_model_v2.py` | 65×65, two layers (dense → relu → readout, `rows_m=10`) | **P12:** the COMPLETE trained model through PoUW — layer 2 consumes `relu(layer-1 NODE-VERIFIED output)` through a node-enforced chain edge; the readout settles its SEMANTIC 42,250 MACs |
| `attention_experiment.py` | 65×65 × 4 claims | **P13/P14:** the attention path (Q·Kᵀ → transpose → softmax → ·V ) with BOTH chain edges and the certified softmax node-enforced |
| `worker_verifier_split.py` | 65×65, `--verify-mode external-proof` | **P14/P16:** an independent worker computes + proves; the node never recomputes (gemm_ms=0, prove_ms=0); proof struct 512 B / wire 2,429 B |
| `fleet_rehearsal.py` | THREE nodes (three loopback IPs, three keys) | **P15:** the cross-node double-count (T3) and the node-local chain registry measured LIVE; the parser attack survived |
| `layernorm_chain_experiment.py` | 65×65, two claims | **P17:** the ROW-WISE certified LayerNorm consumed through a node-enforced chain edge (a chain-integrity demonstration; batch-axis in the model convention — see the next row) |
| `layernorm_survey.py` | pure numerical (no node) | **P17/P18:** the reproducible float64 survey of the LN law — transformer-width, small-width and BOUNDARY domains, the per-row table, the disclosed small-value deviations |
| `multilayer_inference_experiment.py` | 65×65, two claims (strict, recompute) | **P18:** a TRAINED two-layer model (W1 → per-sample LayerNorm with gamma/beta BOUND to the model commitment → W2) as a node-enforced chain; the FINAL logits equal an independent integer oracle (4225/4225); five probes refused by name |
| `fleet_isolated_rehearsal.py` | FOUR nodes in separate network + mount namespaces | **P18:** peering across independent network stacks, a real link-down PARTITION, netem latency/loss, a process crash + restart, the cross-node double-count — one kernel, honestly scoped |
| `transformer_block_experiment.py` | 65×65, NINE claims (strict, exact; recompute node + external-proof verifier) | **P19:** a transformer block (embedding → Q/K → rotary → attention softmax over integer logits + residual → RMSNorm(γ1,β1) → tanh-GELU MLP → RMSNorm(γ2,β2) → pooling → readout) as a node-enforced claim chain; the model is quantization-aware-TRAINED under the exact laws (95.11% exact-integer test accuracy vs 95.78% float reference and 95.78% for that reference quantized after training — the laws cost nothing measurable here; the first draft's 7.1% was a defect of that draft's code, not reproduced after the rewrite); every one of the 9 × 4225 results equals an independent integer oracle on both nodes |
| `registry_content_experiment.py` | THREE kernel-isolated stacks (seed + external-proof verifier + a default-law control) | **P19:** the durable registry journal (SIGKILL + restart: the same content refused 409, a relu child of the pre-crash parent verified) and the content decree law (a peer's settled content refused 409 "settled on a peer" after 1.0 s), with the simultaneous race MEASURED and the volatile default re-credit measured as the control |
| `verification_economics.py` | n = 65/96/128/192, worker vs verifier vs recompute | **P19:** the verifier's cost against the node's own recompute and a numpy int64 recompute, the scaling exponents, the wire overhead, and a LABELLED GPU row (a model, not a measurement: no GPU on the host) |
| `verification_economics.py --challenge-law sha2` | n = 65/96/128/192 | **P20:** the verifier under SHA-256 commitments: 9.8 ms at n = 65 (was 329 ms), still 67x slower than recomputation — no crossover claimed |

The node computes C = a × b (first × second operand — the law `test_step47`
pins), so the trained weights take field `a` and the activations field `b`:
`C[i][j] = sum_k W1q[i][k] · X^T[k][j]` = the dense layer's pre-activation for
unit i on sample j.

The real-model option (`--mode real-model`) loads **real pretrained weights** of
the DenseNet-121 ImageNet classifier dense layer (`fc1000`, 1024×1000 float32)
from the companion file `densenet_fc1000_quant64.json`:

- Source: `densenet121_weights_tf_dim_ordering_tf_kernels.h5`, Google's official
  Keras-Applications bucket (SHA256 recorded inside the artifact).
- Matrix A = rows 0:64, matrix B = rows 64:128 of the same kernel (cols 0:64) —
  both are REAL model weights.
- Quantization: symmetric max-abs int8 (`q = round(w / maxabs * 127)`, maxabs
  recorded). Negative integers are encoded into the Pallas field as `p − v`
  (canonical mod-p representation).

## Prerequisites (ordinary Linux)

- Ubuntu 22.04+/Debian 12+ (or any Linux with the equivalents)
- `g++` (C++20-capable), `cmake ≥ 3.16`, `ninja` (`sudo apt install g++ cmake ninja-build`)
- `git`
- `python3 ≥ 3.10` (standard library only — the scripts need **no** pip packages)

## Exact steps

```bash
# 1. Get the code (repo commit recorded in every receipt)
git clone https://github.com/sarinsk629-blip/hsma-core.git
cd hsma-core

# 2. Build only the node binary (no CUDA needed — CPU band is fine)
cmake -B build -G Ninja
cmake --build build --target epoch_node -j$(nproc)

# 3. Start ONE node in a writable directory (its explorer answers on port+1000)
mkdir -p ~/hsma-exp && cd ~/hsma-exp
HSMA_TESTNET_CPU_FOLD=1 /path/to/hsma-core/build/epoch_node 31233 2>&1 | tee node.log
#   -> explorer: http://localhost:32233
#   (HSMA_TESTNET_CPU_FOLD=1 is REQUIRED for the 65x65 settlement experiment on
#    CPU-only machines; harmless for the 64x64 experiment.)

# 4. Run the main experiment (64x64)
python3 hsma_pouw_experiment.py --node http://localhost:32233 --mode synthetic
#    real model weights instead:
python3 hsma_pouw_experiment.py --node http://localhost:32233 --mode real-model

# 5. Run the settlement experiment (65x65)
python3 hsma_settlement_experiment.py --node http://localhost:32233 --node-log node.log

# 6. Inspect receipts (JSON, API-key-free by construction)
cat receipt_*.json | python3 -m json.tool
```

## What the receipt contains

Dimensions, matrix law + real-model provenance, the SHA-256 input commitment
(node's and independently recomputed), work id, the node's self-verification
result, independent elementwise match statistics, all timings, the HSMA repo
commit, the script's own SHA-256, and (for 65×65) the node-log settlement
evidence. API keys are redacted by construction and the scripts refuse to write
a receipt containing a key pattern.

## Server defects found BY this experiment (repo commit 7522f02) — FIXED in the next commit

0. **Duplicate-work credit farming** (the Dec-2026 audit's central finding): the
   settlement law's once-only rule was keyed by `work_id` ALONE, and the
   per-epoch settled map was CLEARED at every epoch ceremony reset — identical
   matrices resubmitted under a fresh work id (or the same id in a later epoch)
   re-earned full useful-work credit every time. The 30-claim experiment above
   itself submitted the SAME bytes 30 times and was credited 30 times — the
   audit caught what the experiment accidentally demonstrated.
   **FIXED (DEF-426, the content law):** the canonical workload identity
   `cid = SHA256("HSMA/POUW/WORK-CONTENT/v1" ‖ le32(n) ‖ ic)` — the exact input
   bytes plus the shape, deliberately EXCLUDING work_id/submitter/node/epoch —
   now settles ONCE, process-persistently (it survives the epoch ceremony reset
   BY DESIGN), across work ids, epochs and mint paths. Enforced at three layers:
   the submit gate (`409 duplicate_work`/`duplicate_inflight`, naming the
   identity and the first work_id), the settlement law (duplicates settle 0,
   logged with the reason), and the pool audit (`content_dupes` reported in the
   `/verifier` receipt — a duplicate is an economics event, not a forgery, so it
   is REPORTED, never silent, but does not fail the honesty verdict).
   Legitimate repeated inference is UNTOUCHED: new inputs = different ic = full
   credit. Pinned fail-closed by `conformance/test_step74_duplicate_work.cpp`
   and proven LIVE by the experiment's [3b/6] probe (resubmit → 409, identity
   matching the script's independent Python mirror). Threat model and honest
   scope (node-local registry, restart window, cross-node gap):
   `docs/POUW_THREAT_MODEL.md`.
1. **`POST /submit_gemm` response field swap** (`include/hsma/explorer.hpp:592-595`):
   the `snprintf` passed the tier label and the commitment hex in swapped order,
   so the JSON key `"commitment"` carried the tier label (`"fleet"`) and the key
   `"verification"` carried the SHA-256 commitment. The scripts detected the swap,
   verified the commitment against the field that actually carried it, and recorded
   `server_field_swap_detected: true` in the receipts instead of masking it.
   **FIXED (DEF-424):** the response now carries `"tier"` for the label and
   `"commitment"` for the SHA-256 input commitment — no `"verification"` field at
   queue time. `conformance/test_step73_api_contract.cpp` pins the exact wire
   contract fail-closed.
2. **Whitespace-sensitive hand-rolled JSON parsing** (`explorer.hpp:470`): the
   ingestion trigger searched for the literal `"a":"` — a request body with
   `"a": "` (a space after the colon, as produced by standard JSON encoders)
   **silently fails ingestion** and the node substitutes its own faucet
   matrices, returning a normal-looking queued response. Discovered when the
   first run of this experiment verified 0/4096 elements; the scripts now send
   compact JSON and document the sharp edge.
   **FIXED (DEF-425):** the member lookup is whitespace-tolerant everywhere
   (`json_member_pos`/`json_member_str`); the regression test submits a
   pretty-printed body and requires the CLIENT's bytes to be ingested.
3. **Dead clamp on out-of-range n** (`explorer.hpp:435`, found in the
   follow-up audit): `n > 256` was silently clamped to 64 — the documented
   400 was dead code. **FIXED (DEF-423):** out-of-range n is a hard 400 that
   queues nothing (pinned by the same test).

The `receipts/` folder holds the three JSON receipts from the original run
(2026-12-22, commit 7522f02) exactly as captured — including the
`server_field_swap_detected: true` evidence. They are historical evidence of
the run against that commit; re-running the scripts against the FIXED node
yields receipts without the swap fields.

## Actual results (2026-12-23, commit 7522f02, CPU band, this machine)

| Run | work_id | ingested | preimage byte-exact | independent elementwise | node self-verified | settlement |
|---|---|---|---|---|---|---|
| 64×64 synthetic | 1 | true | a+b exact | **4096/4096** | true | n/a (below claim band) |
| 64×64 DenseNet-121 fc1000 | 2 | true | a+b exact | **4096/4096** | true | n/a (below claim band) |
| 65×65 settlement | 3 | true | a+b exact | **4225/4225** | true | **274,625 MACs settled once, 0xC1 claim-decree folded** |

Timings on this machine: node processing ~2.5–2.7 s per work item; independent
pure-Python field GEMM ≤ 0.03 s; full script runs a few seconds each.

## Actual results — the INFERENCE + SETTLEMENT run (2026-12-23, commit 92a2c3a)

`receipts/receipt_65_inference_settlement.json` (30 claims, one solo node,
`HSMA_TESTNET_CPU_FOLD=1`, ~5 min wall clock):

| Evidence | Result |
|---|---|
| Model | dense 65→65 trained in-run on scikit-learn digits (80 epochs, seed 42, split random_state 7) — float test acc **0.9622**, quantized-forward acc **0.9622** (LOCAL CONTEXT ONLY) |
| Ingestion + contract | 30/30 claims: `commitment` field carries SHA256(le(A)\|\|le(B)) (DEF-424 fix verified LIVE), no `verification` field, tier label correct |
| Preimage | 30/30 byte-exact via /claim_inputs |
| Independent verification | **126,750 / 126,750** elements (30 × 4225) by pure-Python mod-p GEMM — no floats, no HSMA code |
| Model linkage | 30/30: decoded field C == the trained layer's integer pre-activations `W1q @ X^T` (the proven GEMM IS the model's dense-layer forward) |
| Settlement | 30 claims settled exactly once, **8,238,750 MACs** total (30 × 274,625) |
| Claim decrees | 30 folded as 0xC1. **Epoch accounting, stated precisely:** the log's `[pi_E] epoch N: wrap_verify ACCEPT` lines are recorded at each epoch COMPLETION, and the parsed log spans the node's WHOLE process lifetime — so the receipt's ACCEPT entries (epochs 0, 1, 2, 3) are the completions OBSERVED in that window (baseline included), while the 30 claims folded across the three SETTLEMENT-BEARING epochs (k=10 claim-decrees each). An earlier version of this README said "three completed epochs" next to "pi_E ACCEPT at epochs 0, 1, 2, 3" — that mismatch was exactly what the Dec-2026 audit flagged; the receipt now carries the `epoch_accounting` section stating both numbers and what each means |
| Verifier pool receipt | `has=true, tier1_ok=1, tier2_ran=1, tier2_ok=1, macs_spent=274625, pass=true` (the receipt ChatGPT found missing in the Dec-2026 run — one audit per epoch lifecycle; the pool holds one claim per audit because the node proves exactly one GEMM per tick) |
| **E+2 voice activation** | `[useful] self voice = stake law: 50000 -> 100000` — bonds deposited at epoch 1 activated at epoch 3 (the stake law's lag), and the consensus voice followed the cluster cap (100,000) |

Honest gaps of this run (stated, not blurred): solo node (no multi-host
adversarial traffic); the pool audit ran at pool size 1 by the one-GEMM-per-tick
mechanics; the MSSC finality of the epoch headers was single-node (no fleet
vote spread); the readout layer W2 was NOT submitted (the proven GEMM is the
first dense layer's forward, not the full inference).

## Actual results — the DEF-426 run (2026-12-23, one host, `HSMA_TESTNET_CPU_FOLD=1`, ~3.6 min wall clock)

`receipts/receipt_65_inference_settlement_def426.json` — the FIRST run under the
content law, and the first whose PASS is FAIL-CLOSED over seven gates
(G1..G7, all printed PASS; the verdict text is now equivalent to the evidence):

| Evidence | Result |
|---|---|
| Legitimate repeated inference | 30 claims, SAME trained weights (field `a`), **30 DISTINCT batches of real test images** (field `b`, stride-7 windows) — 30 distinct input commitments (`input_commitments_all_distinct: true`) — the DEF-426 policy in action |
| Independent verification | **126,750 / 126,750** elements matched mod-p across all 30 distinct batches |
| Model linkage | 30/30: the proven GEMM is the model's dense-layer forward for THAT batch |
| Settlement | 30 claims settled **exactly once** (unique work ids), **8,238,750 MACs == expected** (G2+G3) |
| Pool receipt | exists AND `pool.pass: true`, `content_dupes: 0` (G4 — the audit's "PASS must require the pool to explicitly pass", owned) |
| Epoch proofs | every recorded `[pi_E]` ACCEPT, 30 claim-decrees folded (G5); the epoch-accounting explanation is IN the receipt (`epoch_accounting`) |
| E+2 voice | `(60 -> 50000)` at the genesis bond's activation, `(50000 -> 100000)` at the settle bond's activation — DERIVED from the stake law and matched (G6) |
| **DEF-426 duplicate probe** | re-submitting claim 1's exact bytes under a fresh work id → **HTTP 409** with the canonical content identity matching the script's independent Python mirror and `first_work_id` == claim 1 (G7) — the Dec-2026 audit's exact exploit, now rejected LIVE |

Two-operator rehearsal v2 (same host — a topology rehearsal, NOT the two-machine
result, per docs/TWO_MACHINE_TEST.md section 6; receipt
`receipts/receipt_two_operator_rehearsal.json`, captured 2026-12-23 at commit
ff04ae665d48): STRENGTHENED topology — two separate node PROCESSES in separate
working directories, B minted its OWN self-serve API key on A's node, A
reachable at a distinct network endpoint (127.0.0.2, not merely localhost), and
B ran its OWN node PEERED to A's (`--seed 127.0.0.2:31233` — "[peer] connected
to seed") so the B5 fleet-visibility check ran for real. `operator_a_submit.py`
submitted one genuine n=65 claim (work 1) and exported the key-free evidence
file; `operator_b_verify.py` — with ZERO trust in A's self-verification —
passed B1 (preimage→ic byte-exact), B2a/b/c (pure-Python mod-p recompute
byte-exact vs /result), B3/B3b (claim identity + content identity re-derived),
B4/B4b/B4c (cross-operator duplicate resubmit → 409, cid mirror match,
first_work_id match), B5 (own peered node's pool state reported honestly):
verdict INDEPENDENTLY VERIFIED. What this does NOT prove (stated, not blurred):
two physical machines, multi-operator consensus, cross-node dedup, adversarial
traffic. The real two-host run is the next milestone.

## Actual results — the TRIVIAL-MUTATION PROBE (2026-12-23, one host, commit ff04ae665d48)

`receipts/receipt_trivial_mutation_probe.json` — the Dec-2026 audit's Part B
question ("Test whether trivial input changes can manufacture rewards")
answered EMPIRICALLY on a live node. The probe submitted 1 base workload plus
9 mutations, each flipping EXACTLY ONE 32-byte field element of field `b`
(1 of 4,225 elements = 0.0237% of one operand), fresh work ids, 10 claims =
one epoch fold:

| Evidence | Result |
|---|---|
| Base claim | settled FULL credit (274,625 MACs) |
| 9 single-element mutations | **9/9 accepted, 9/9 settled FULL credit** — 2,471,625 MACs, **90.0% of the epoch's settled credit** for 0.0237%-changed inputs |
| Control: base bytes verbatim | **HTTP 409** — the DEF-426 content law is ACTIVE; the mutations are NOT duplicates, which IS the finding |
| Pool receipt | `has=true, size=1, tier1_ok=1, content_dupes=0, pass=true` |
| Verdict | **FARMING CONFIRMED**: `unique computation != useful AI computation`, measured. The content law (DEF-426) is working exactly as designed — every mutation IS a distinct canonical identity; the gap is the ECONOMIC usefulness rule, owned in `docs/ECONOMIC_USEFULNESS_DESIGN.md` (P1 registered-model binding, P2 input provenance, P3 authenticated demand). No reward rule was changed to chase this — the audit's instruction is to design the promise first |
| Threat-model entry | T5 (`docs/POUW_THREAT_MODEL.md` §1) — OPEN by design, designed not implemented |

## Actual results — the P12 DEMAND-POLICY run (2026-12-23, one host, `--demand-policy strict`)

`receipts/receipt_p12_demand_policy.json` — the P1/P2 law (DEF-427) proven live
on one node. The farming shapes fold FIRST (they are the epoch's first claims —
nothing hides in a later epoch):

| Evidence | Result |
|---|---|
| Policy | `strict` — announced at boot, carried by /api and every submit receipt |
| Model registration (P1) | `model_cid` matches the pure-Python mirror exactly (sha256('HSMA/POUW/MODEL/v1'||le32(65)||a_bytes)); training law IMPORTED from the 30-claim experiment |
| Dataset registration (P2) | 10 batches of REAL digits test images; `dataset_cid` matches the mirror; a duplicate-batch registration attempt is a hard 400 (the index-replay hole, pinned in test_step75) |
| F1 forged provenance | one-element mutation claiming batch_index 0 → **400, no work id consumed** |
| F2 mutation without provenance | model-bound only → **settled 0, `USEFULNESS_UNPROVENANCED`** named in the log |
| F3 random unbound GEMM | **settled 0, `USEFULNESS_UNBOUND`** named in the log |
| 10 legitimate claims | same trained weights × 10 DISTINCT real batches, each with model_cid+dataset_cid+batch_index → **10/10 settled FULL credit (2,746,250 MACs)** |
| Duplicate probe | claim 1's exact bytes again → **409**, content_identity_v2 == the Python mirror |
| Re-provenancing probe | same bytes through a SECOND dataset (rotated indices) → **409 with the SAME v2 identity** — the dataset is the evidence, not the identity |
| /verifier demand counters | `settled_provenanced: 10, zero_unbound: 1, zero_unprovenanced: 1, policy: strict` |
| Verdict | **FARMING CLOSED — 5/5 gates PASS**: the P10 receipt's "FARMING CONFIRMED" is answered by design, implemented, and measured |

What this does NOT prove (stated, not blurred): the registered model is real or
demanded (registration is Sybil-open — the P1.5 identity/bond step), that the
dataset is valuable demand (P3), cross-node dedup (T3 — the 5.1-5.4 fleet path,
pending the independent protocol review), or two-machine operation.

## Actual results — the COMPLETE-MODEL run (2026-12-24, one host, `--demand-policy strict`)

`receipt_complete_model.json` — the external review's directive ("prove one
complete small model first... prove the whole computation, not just isolated
matrix multiplications") executed on the live claim path. The first inference
experiment said honestly "readout layer not submitted"; THIS run closes that:

| Evidence | Result |
|---|---|
| Model | the SAME trained net as the 30-claim run (ONE training law, imported via `build_model_full` — determinism re-verified: float/quant acc match the recorded receipt bit-for-bit), now with BOTH layers riding the law: hidden W1q + readout W2q (int8, zero-padded into the 65x65 claim shape) |
| Layer-1 claims | 10/10 node-verified with 4225/4225 pure-Python mirror matches AND pre-activation linkage (every output element == the model's integer pre-activation) |
| The chain | layer-2's input A = relu(C1) derived from the NODE-VERIFIED result matrix (not the client prediction — the two are asserted equal per element); registered as derived dataset D2 so the P2 law binds the layer-2 input identity |
| Layer-2 claims | 10/10 node-verified with 4225/4225 mirror matches; logits rows elementwise-exact vs the integer oracle |
| Tamper probe | ONE byte of the layer-2 input flipped, claiming D2 → **400, no work id consumed** — the P2 provenance law IS the chain-input enforcement today |
| Duplicate probe | L1[0] exact bytes again → **409**, v2 == mirror |
| Wrong-model probe | the readout GEMM submitted under the HIDDEN model's paperwork → **400 (fail-closed)** |
| MAC accounting | settled shape = 274,625/claim; the readout's SEMANTIC work = 42,250 MACs (55 structural zero rows) — BOTH recorded; variable-shape claims are the next protocol step |
| Verdict | **COMPLETE MODEL THROUGH PoUW — 7/7 gates PASS** (the receipt's honest_scope names what it does NOT prove: node-side chain enforcement is the review-gated protocol step — `docs/PROTOCOL_REVIEW_PACKET.md`) |

## Actual results — the MEASURED ECONOMICS (2026-12-24, one host, CPU band)

`receipt_pouw_benchmark.json` — the review's economics table, measured not
estimated, at claim sizes n = 65 / 96 / 128 (n³ = 274,625 / 884,736 / 2,097,152
MACs per claim), open policy (this measures the MACHINERY, not demand):

| Metric | What the receipt records |
|---|---|
| submit encode | client-side field-encoding time for both operands |
| wire bytes | the actual POST body (both n×n matrices, hex) |
| verify latency | submit → DONE (the sum-check verification as the caller experiences it, incl. queue/fold pacing) |
| verifier MAC rate | n³ / verify latency (MACs cleared per second) |
| auditor cost | ONE pure-Python independent mod-p GEMM recompute per size (single thread) + its MAC rate — the independent auditor's price |
| result payload | the verified C matrix size on /result |

THE HONESTY LINE (the review's own distinction, adopted verbatim): this is
EXACT FIELD ARITHMETIC (F_p) on CPU — NOT an FP16/FP32 GPU benchmark, and it
must not be read as one. These numbers answer "what does VERIFICATION cost
relative to COMPUTE", not "how fast is inference vs a GPU cloud". The
sum-check proof's transport size at claim scale is not yet exposed on the API
(it rides the epoch fold; its accounting lands with the P1-13 fold
instantiation) — the receipt says so instead of guessing.

## Actual results — the P13 COMPLETE-MODEL v2 run (2026-12-28, one host, `--demand-policy strict --shape-law exact`)

`complete_model_v2.py` re-runs the complete two-layer model with the DEF-428 chain law ON and the DEF-429 semantic credit ON (import: same training law, same client mirrors):

- **10/10 layer-1 claims** node-verified (4225/4225 mirror + pre-activation linkage), each settled **274,625 MACs** (full shape).
- **10/10 layer-2 claims** node-verified, each with a DECLARED node-enforced relu chain edge (`chain_b_parent` = the layer-1 claim's v1 content identity) and `rows_m=10` — each settled **42,250 MACs** (the SEMANTIC readout work; the padded 274,625 inflation is gone from the settlement).
- **The chain-isolation probe** (the new evidence): the forged layer-2 input was registered as its OWN dataset (Sybil-open by design) so the P2 provenance law PASSED for it — the claim was then rejected 400 BY THE CHAIN LAW (`chain_b` named). DEF-428 is strictly stronger than the provenance law; the P12 client-pinned boundary is closed.
- Probes: tampered layer-2 input -> 400 (P2 law); duplicate L1[0] -> 409 with the v2 mirror match; readout under hidden-model paperwork -> 400 fail-closed.
- Verdict 9/9 gates PASS; logit label-match 62-64/65 per window (local context); `receipt_complete_model_v2.json`.

## Actual results — the P13 PROOF ECONOMICS, SEPARATED (2026-12-28, one host, CPU band, open policy)

`pouw_benchmark_v2.py` decomposes the verifier's internal work per claim (CA-R403 — the review's "measure proof-generation cost, proof transport size and verification cost separately"):

| n | MACs | GEMM recompute (node) | sum-check GENERATE | crypto VERIFY | proof size | auditor (pure Python) |
|---|------|----------------------|--------------------|---------------|-----------|-----------------------|
| 65 | 274,625 | 21.4 ms | 342 ms | 342 ms | 512 B / 7 rounds | 50 ms |
| 96 | 884,736 | 69.4 ms | 750 ms | 747 ms | 512 B | 160 ms |
| 128 | 2,097,152 | 165 ms | 1332 ms | 1329 ms | 512 B | 360 ms |

- The proof STRUCTURAL size is measured; the WIRE serialization still rides the epoch fold (P1-13) — stated, not guessed (CA-R400/403).
- THE HONEST FINDING (in the receipt): at these CPU-band sizes the PROOF WORK dominates the recompute, and the proof path does NOT yet beat plain recomputation in CPU time at small scales — the numbers exist so the engineering has a target.
- Verdict 4/4 gates PASS; every metric bound to its work_id; `receipt_pouw_benchmark_v2.json`.

## Actual results — the P13 ATTENTION PATH (2026-12-28, one host, `--demand-policy strict`)

`attention_experiment.py` puts the ATTENTION GEMMs through the external claim path (the review's P13-D directive), tokens = the 65 feature positions, quantized int8 random projections (a mechanism demo — NO accuracy claim):

- Q/K/V projection GEMMs: 6/6 claims node-verified (4225/4225 mirror + integer-oracle exact).
- **The scores GEMM S = Q^T x K rides the claim path with BOTH edges node-enforced**: `chain_a` = TRANSPOSE of the verified Q, `chain_b` = IDENTITY of the verified K.
- The context GEMM CTX = Aq x V: `chain_b` node-enforced on the verified V; the a-side Aq = round(2^15 x softmax(S)) is the CLIENT-PINNED hop (derived from the node-verified scores; the node cannot re-derive a softmax yet — residual #6, disclosed in the receipt).
- Probes: tampered a-side -> 400 naming chain_a; declaring RELU where TRANSPOSE was true -> 400 (op confusion); tampered b-side -> 400 naming chain_b; duplicate Q[0] -> 409 with the v2 mirror.
- Verdict 8/8 gates PASS; `receipt_attention_path.json`.

## Honest reading of "independent"

- The node's `"verified": true` on `/result/{id}` is the node's **self**-check of a
  proof it generated itself. It is never labeled independent here.
- The scripts' independent check = byte-exact preimage via `/claim_inputs/{id}` +
  elementwise recompute in a separate pure-Python field-arithmetic implementation.
  That is recompute-based verification with verifier-held arrays — exactly the
  independence class the current HSMA code honestly supports (see the
  `include/hsma/pouw.hpp` honest-boundary comment; succinct proof-object
  verification is a future PCS upgrade).
- At n ≤ 64 nothing folds or settles (claim band is 65–256). Only the 65×65 run
  exercises settlement.
- The consensus voice change activates at epoch E+2 and the header settlement
  tail lands at epoch completion — **not** observable in a short solo run; the
  settlement record itself is.

## P14 — THE RECEIPT PROVENANCE LAW (CA-R404) and the two-commit evidence discipline

Every P14+ receipt carries a `provenance` block (`provenance.py`): the full and
short commit SHA, the dirty-tree flag AND the dirty file list, the build config,
the compiler, the node binary's SHA256, the experiment command, the node boot
command, and the host. **A receipt from a dirty tree is refused** unless the
operator sets `HSMA_ALLOW_DIRTY=1` (recorded loudly in the block).

THE DISCIPLINE (fixes the P13 gap where all three receipts named the P12
commit f9218d8e0def because the P13 code was still uncommitted):

1. land the CODE commit first (laws, node, tests, docs),
2. run the experiments on the CLEAN checkout,
3. land the receipts in a SECOND commit — each receipt names the exact commit
   whose code produced its numbers.

## Actual results — the P14 WORKER/VERIFIER SPLIT (one host, `--demand-policy strict --shape-law exact --verify-mode external-proof`)

`worker_verifier_split.py` + `tools/claim_worker.cpp` (CA-R405): the worker is a
SEPARATE process running a DIFFERENT binary — it computes C, proves
(`prove_gemm_v2`), self-checks, and delivers (a, b, C, proof) in the proofserde
v1 wire format. The node verifies the FULL v2 chain on the delivered arrays and
NEVER performs the n^3 recompute:

- /verifier proof_metrics at the verifier: `gemm_ms = 0`, `prove_ms = 0` BY DESIGN;
  `verify_ms` = the O(n^2) fold + sum-check identity time.
- The proof WIRE size (~2.5 KB at n=65) is reported next to the 512 B structural
  size — never conflated (CA-R400).
- One-byte tampered delivered C -> killed by the proof's comC cross-check; one-byte
  tampered proof -> killed (parse or chain); claim WITHOUT c/proof -> loud 400
  naming external-proof, no work id consumed.
- THE GRAPH INTEGRITY RESULT: the externally-settled result becomes a chain
  parent — a relu child re-derives against it and verifies. DEF-428/DEF-431 hold
  over PROOF-VERIFIED bytes.
- Verdict 9/9 gates PASS; `receipt_worker_verifier_split.json`.
- HONEST SCOPE: one host, TWO PROCESSES (two physical machines stay owned); the
  verifier receives the O(n^2) operand arrays (disclosed bandwidth; succinct
  no-submission binding = P1-22); integrity rests on the sum-check soundness
  (<= 2(n-1)/p), stated in threat-model residual #7.

## Actual results — the P14 REGISTRY BOUNDS + CERTIFIED SOFTMAX (DEF-430 / DEF-431)

- DEF-430 (review question Q5, implemented): commitment follows credit — a
  0-credit event can no longer grow the chain registry; `--chain-cap` /
  `--chain-quota-epoch` / `--chain-retention-epochs` are loud flags whose
  refusals (CHAIN_CAP_REACHED / CHAIN_QUOTA_REACHED) carry /verifier counters;
  `edge_check` names every failure (OK / UNKNOWN_PARENT / EXPIRED / MISMATCH).
  Pinned in `test_step77_registry_bounds.cpp`.
- DEF-431 (review question Q7's rule, done in order): the certified quantized-
  softmax op — CERT_EXP[k] = round(exp(-k)*2^32), exact integer arithmetic,
  float-free — stated in the header BEFORE implementation, pinned in
  `test_step78_softmax_law.cpp` against hardcoded Python mirrors, and
  NODE-ENFORCED on the attention path (the S settlement commits
  H(certified_softmax(S)); the CTX claim declares the softmax edge; relu-where-
  softmax is a 400 MISMATCH). Max deviation vs the float64 reference: <= 1
  quantization step at scale 2^15, asserted in the experiment.

## Actual results — the P15 FLEET REHEARSAL (three peered nodes, one host)

`fleet_rehearsal.py` (P15, the external review's Priority 2 at one-host honest
scope): THREE independent node processes — A (seed, recompute, strict+exact),
B (external-proof, strict+exact), C (recompute, `--queue-cap 1`) — on THREE
loopback addresses (127.0.0.1/.2/.3), THREE working directories, THREE
independent self-serve keys, B and C peered to the seed via `--seed`:

- F1/F2: three independent operator keys; fleet formation over the P2P
  identity law (`[peer] connected to seed` in both peering logs).
- F3: the worker/verifier split on fleet member B — gemm_ms=0, prove_ms=0,
  4225/4225 elementwise mirror.
- F4: the CROSS-NODE double-count (T3) measured LIVE: the same (a, b)
  content settled FULL credit on BOTH A and B — the node-local registries
  cannot see each other; the boundary measured, not blurred.
- F5: the chain registry's node-locality measured live — the edge against
  A's parent is a 400 UNKNOWN_PARENT on B; the SAME edge is ACCEPTED on A.
- F6: the PARSER ATTACK — the P14-critical malformed proof (tnv = 2^32-1,
  the ~687 GB allocation blob) submitted to live node B — refused at the
  DEF-432 dimension law, the claim FAILED, B kept serving.
- F7: the QUEUE-ADMISSION bound — C at `--queue-cap 1` named 429 QUEUE_FULL.
- Verdict 8/8 gates PASS; `receipt_fleet_rehearsal.json`.
- HONEST SCOPE: three PROCESSES on ONE host with loopback aliases — not
  three physical machines, not independent human operators, not adversarial
  network conditions. The two-PHYSICAL-machine run stays owned.

## P15 — THE PROOF-PARSER LAW (DEF-432) and the fuzz wall

The external audit's CRITICAL finding (independently confirmed): the P14
parser resized its transcript vectors from the UNTRUSTED `tnv` — a ~213-byte
blob declaring tnv = 2^32-1 demanded ~687 GB and could OOM-kill the verifier.
The law now: `tnv == kdim(inner)` (derived from the shape), degree pinned to
2, the blob length bounded BEFORE any allocation and then an EXACT pure
function of the dims (`221 + 32*(5*tnv + 4*onv + 6)`); the ingestion layer
caps the blob at 1 MiB; the work queue is bounded (`--queue-cap`, named 429).
`test_step79_proof_parser_fuzz.cpp` is the wall: the honest-format round trip
(a real prover's blob parses, verifies, and matches the length law
byte-exactly) + every malformed class refused.

## Actual results — the TRAINED MULTI-LAYER INFERENCE + the kernel-isolated fleet (P18)

| Evidence | Result |
|---|---|
| Model | `z1 = W1 x` (65 → 65, bias folded) → `h1 = LayerNorm_sample(z1) · gamma + beta` (per SAMPLE over the 65 features) → `logits = W2 h1` (10 classes), trained in-run on the digits data (seed 42). Float test accuracy **0.9578**; the EXACT integer law's accuracy **0.9578** (450 test samples) |
| Affine parameters | gamma/beta ride the model commitment: registering `{weights, gamma, beta}` yields the `MODEL/v2` cid; the same weights without them yield a DIFFERENT (`v1`) model |
| Layer 1 | `L1 = W1 x Xa^T` node-verified, **4225/4225** against the integer GEMM oracle |
| The hop | the client mirrors `affine LN_sample(L1)` over the VERIFIED L1 (Newton root) and an independent pass (isqrt root) agrees bit-for-bit; no column degenerate |
| The readout | `LG = W2 x H1` with `chain_b_parent = cid(L1)`, `chain_b_op = layernorm_sample_affine`, `rows_m = 10` — the node re-derived H1 from the verified L1 and the MODEL's gamma/beta (`edges: [{side: b, op: layernorm_sample_affine, parent_bound: true}]`) |
| **The final output** | the node's final logits equal a pure-Python integer oracle computed from the RAW inputs **4225/4225**; the padded rows are zero; the node-verified logits classify **62/65** of the batch correctly |
| Probes (all refused by name) | perturbed H1 → 400 MISMATCH · affine-free bytes declared affine → 400 MISMATCH · ROW-WISE (batch-axis) bytes declared per-sample → 400 MISMATCH · a tampered gamma (2×) → 400 MISMATCH · the affine op against an affine-free parent → 400 AFFINE_UNBOUND |
| The isolated fleet | four nodes in separate network + mount namespaces (own loopbacks, own routing tables, private tmpfs, separate keys), CPU-pinned, joined through a virtual bridge: peering across stacks, the worker/verifier split (gemm_ms 0.0 / prove_ms 0.0), **the same content credited by two nodes (double-count observed: true)**, a 40 s link-down partition (API unreachable; the child naming a foreign parent refused `UNKNOWN_PARENT`), netem 50 ms + 10 % loss (24.3 s end to end vs 1.87 s clean), a process crash + restart (**the same content credited again — the registry is process-persistent only**), the parser attack survived, zero surviving processes |
| The partition finding | at heal + 2 s the seed's per-peer rate limiter banned the returning peer (its queued votes arrived in a burst); peering returned at +64 s when the ban expired — recorded, not changed (review-gated; packet Q14) |
| Honest scope | ONE solo node for the model chain; ONE kernel for the fleet (separate network and mount namespaces, not separate credentials — the node process is not in its own user namespace on the development host); a 65-sample batch; a small digits model, not a transformer |

## Actual results — the TRANSFORMER BLOCK trained under the laws, the durable registry, the content decree (P19)

| Evidence | Result |
|---|---|
| The ops | tanh-GELU (≤ 0.75 LSB from float64 in the certified domain), RMSNorm on the ROW and the SAMPLE axis with model-bound gamma/beta, rotary embedding from SHA256-pinned tables, softmax(⌊S/2^32⌋) + I — each law stated exactly before implementation, each fixture from an independent Python mirror (`test_step82`, ASan+UBSan clean) |
| The model | quantization-aware training through a float mirror of the exact laws (straight-through gradients; best epoch by the VALIDATION split). Float reference (no integer laws) **0.9578**; that reference quantized after training: law-fixed scales **0.9578**, sharper 2^32 score scale **0.9578** (every scale table tested ≥ 0.953 — the laws cost nothing measurable on this task); the trained-under-the-laws model under the EXACT integer laws **0.9511** (450 test samples; float-mirror 0.9556; mirror/exact agreement 0.9933) — it did not beat post-training quantization (3 samples apart) and is the verified model because by construction the trained model is the verified model. The first draft's **0.0711** is NOT reproduced by the rewritten oracle: a defect of that draft's code, owned, not isolated before the rewrite |
| The chain | nine claims, every derived operand re-derived by the node from the verified parent (`rope`, `rope_transpose`, `attn_softmax`, `rmsnorm_affine`, `gelu_tanh`): **9 × 4225/4225** equal to the pure-Python integer oracle on the recompute node AND on the external-proof verifier (worker gemm 15–20 ms, prove ~340 ms; node gemm 0 / prove 0) |
| T2 durability | journal-law node: content settles, the node process is SIGKILLed (alive at the kill), restarted in the same namespaces and data dir → "2 records replayed, 1 content ids, 1 chain parents"; the SAME content → **409 duplicate_work: content already settled**; a relu child of the pre-crash parent → **verified, parent_bound** |
| T3 propagation | content settles on the external-proof verifier; its decree reaches the seed in **1.0 s** ("content … marked settled on a peer"); the SAME content on the seed → **409 duplicate_work: content already settled on a peer (decree-law content)** |
| The race (measured) | the same fresh content to two content-law nodes at the same instant: BOTH credited in one run, ONE refused in another — timing-dependent; the law is asynchronous propagation (packet 5.4 stays open) |
| The control | the DEFAULT (volatile / legacy) node, given the identical SIGKILL + restart, credits the SAME content again — the default law is unchanged (CA-R398) |
| Owned on the way | a DEADLOCK in the first fleet run (the own-decree fold took the registry lock for a wire-only mark — fixed, CA-R416); a receive path that had NO sender (the node never transmitted a claim decree — sender added behind the flag, CA-R417); `provenance.py` mis-named the first dirty file (`_git` stripped the porcelain's status columns) |
| Honest scope | ONE kernel (three namespace-isolated stacks, not two physical machines); no store-and-forward (a decree is sent once, to the peers connected at settlement); legacy-law nodes are not protected; the attention resolution is one nat by law; a small digits model — accuracy is LOCAL CONTEXT |



## Actual results — the Stage-1 audit, the authenticated decree, the independent verifier (P21)

| Evidence | Result |
|---|---|
| The audit | three independent read-only audits of the P20 tree (`audit/stage1_{settlement,snapshot,identity}_audit.md`, in the workspace): 1 CRITICAL (a P20 regression: an early `return` made the epoch-completion block unreachable — `current_epoch` never advanced, DEF-451), 3 HIGH (replay FIFO flushed by junk; an unsigned decree attributed by the socket and marking content; `g_work_done` unbounded), and the snapshot protocol's unchecked `write`/`link`/directory-fsync and a reopen failure that silently disabled the journal law (DEF-452). Every confirmed finding is fixed and pinned by `conformance/test_step86`. |
| The authenticated decree (DEF-450) | `--decree-law content-v2`: the signed bytes are tag(22) ‖ epoch ‖ signer ‖ chain tip ‖ decree = 205 B. Live, node E: a stale-epoch decree refused (stale 0→1), a right-epoch wrong-tip decree refused (tip_mismatch 0→1), an unsigned decree dropped (dropped 6→7), **no content marked** by any refused decree, the content the refused decrees named **settled** (credited), the node's own content settled. Under BOTH content laws an unsigned decree is unattributed (the P20 socket fallback is closed). |
| The clock | the content-v2 node reached **epoch 1** before the gate ran — the first live evidence the epoch advances (DEF-451). The gate reads the live epoch from the API. |
| The independent verifier (DEF-448) | `reference_verifier.py`: Poseidon-3, the sponge and sha2 commitments, the FS challenges, the degree-2 sum-check and the witness binding re-implemented in Python from `docs/POUW_PROOF_SPEC.md`, sharing no code with the C++. Agrees on every golden vector. **It found a defect in itself**: the first draft never compared the proof's γ/δ to the FS derivation and accepted tampered challenges; the campaign caught it. |
| The mutation campaign (DEF-449) | **1,278 mutations** (879 sponge at n = 8/16; 399 sha2 at n = 8): every field element independently mutated nine ways, version/dims/degree/round counts, truncation and extension, swapped rounds and challenges, input substitution, operand swap. **Accepted by either verifier: 0. C++/Python disagreement: 0.** Mixed-law proofs refused at comA. |
| The identity law (DEF-449) | `docs/CONTENT_IDENTITY_SPEC.md`: ONE credit identity (`cid = SHA256("HSMA/POUW/WORK-CONTENT/v1" ‖ le32(n) ‖ ic)`), stated once; the model-bound `cid_v2` is provenance-only. `identity_vectors.py` re-derives every identity from the spec and agrees with the C++ vectors — and **caught a 21-vs-22-byte tag error** in the first authenticated-decree implementation. |
| The soundness budget (DEF-447) | wrong output ≤ 2^-250, sum-check rounds ≤ 2^-250 at n = 256; the array-commitment collision bound 2^-128 **dominates**: the system claims **128 bits**, with Poseidon / SHA-256 / Fiat–Shamir / field named as the assumptions. |
| Honest scope | ONE host (five namespace-isolated stacks). The cross-node simultaneous race is still detected, not resolved. Member keys are Sybil-open (a signature names a slot). The proof-carrying challenge-response is not implemented. Stake and epoch counters are not journalled. The snapshot copy is not atomic with the journal lock (single-threaded caller today). Byte identity credits transposed operands under a new registration. No GPU, no multi-machine run. |

## Actual results — the adversarial campaign, run on the P21 tree first (P22)

Every attack below was executed against the UNMODIFIED P21 production tree (`81b2dd3`, binaries built from it; the
Python verifier extracted from git) before any fix, and the result recorded. "Baseline" is that run; "fixed" is the same
script against the P22 binary.

| Attack (script) | Baseline result | Fixed result |
|---|---|---|
| Coordinated invalid output (`tools/forged_output.cpp`): honest sum-check for A·B, output claim the fold of a false C′ | **Python verifier ACCEPTS** (sponge and sha2); C++ REJECTS | Both REJECT (`initial sumcheck claim != output claim`) |
| Extended mutation campaign against the P21 verifier | **6 accepted, 6 disagreements** (sponge, n = 8/16) | 0 accepted, 0 disagreement (885 sponge, 402 sha2) |
| Partition double settlement, `content` law (`double_settlement_attack.py`) | **Both credit; both survive reconnect and SIGKILL+restart; conflicts 0/0** | Both still credit (no revert); **conflicts 1/1, by identity 1/1** |
| Partition double settlement, `content-v2` | Both credit; **every v2 counter 0; wire 205 B (the decree was never valid)** | Both credit; **accepted 1, parent_tip 1, conflicts 1/1; wire 301 B** |
| Partition double settlement, `--settle-law elected` (explicit member ids) | (law did not exist) | **Both REFUSE (0 MACs)** — the election names a third seat |
| Four-node barrier race, `open` | (not run) | 1 of 4 credits (timing; conflicts 3 on the seed) |
| Four-node barrier race, `elected` | (not run) | **0 of 4 credit** (liveness trade) |
| Identity attacks (`identity_attack.py`) | exact dup 409; **transpose 200 + 274,625 MACs (a second full credit)**; affine model 409; new dataset 409; reordered 409 | unchanged (stated, not fixed — packet Q24) |
| Decree replay (registry fleet gate A4) | (gate did not exist) | 300 replays + 256 junk + 1 replay: **refused every time, nothing marked** |
| SIGKILL at four boundaries (`crash_durability_attack.py`) | zero or exactly one durable credit at every boundary | unchanged |
| Resource attacks (`resource_attack.py`) | n=0/2³¹−1/257/−1/10⁹ → 400; malformed JSON → 400; 17 MB → 429; 60 corrupt proofs → 59×429+1×200; 40 concurrent at cap 8 → 33×429+7×400; RSS 4.1→7.9 MB | unchanged |

The soundness bound in `docs/POUW_PROOF_SPEC.md` was corrected: the wrong-output term is (rows + cols − 2)/p = 510/p ≈ 2^−245
at 256² (P21 said 16/p); the 128-bit claim is unchanged because it is dominated by the commitment assumption.

## Actual results — the large claims and the corrected economics (P23)

**Scripts:** `large_claim_experiment.py` (one external-proof node booted with
`--claim-n-max 4096 --large-claim-dir …`, `HSMA_TESTNET_CPU_FOLD=1`, the independent
`claim_worker --raw`, registration and claims by FILE), `recompute_baselines.py` (the
float64 reference, the exact 17-bit-limb recompute verified against big integers) and
`tools/economics_scale` (the verifier's components without proving, to n = 4,096).

| n | status | MACs credited | proof wire | node verify | worker field GEMM | float64 GEMM (baseline receipt) |
|---|---|---|---|---|---|---|
| 256 | DONE, verified | 16,777,216 | 2,717 B | 51.3 ms | 1.36 s | 0.3 ms |
| 512 | DONE, verified | 134,217,728 | 3,005 B | 208.5 ms | 12.6 s | 2.2 ms |
| 1,024 | DONE, verified | 1,073,741,824 | 3,293 B | 840.2 ms | 127.7 s | 17.2 ms |
| 2,048 | DONE, verified | 8,589,934,592 | 3,581 B | 3,512.1 ms | 1,266.5 s | 116.3 ms |

The reading of these numbers — which recompute is exact, where the verifier's time goes,
why a Freivalds round is the honest competitor when the verifier holds the data, and why
the succinct commitment is the real path — is `docs/ECONOMIC_FEASIBILITY.md`.
The table is the receipt regenerated on the clean tree at `e2181ea`, after the P24 pull request
(DEF-467..474), with full-width field elements as inputs (`--input-width full255`, DEF-471).
Honest scope: one CPU-only host (2 cores, SHA extensions, 7 GB), a testnet node under the
CPU-fold opt-in, the worker on the same host. The n = 10,000 rows in that document are
modelled from n = 4,096 by the n² law.
