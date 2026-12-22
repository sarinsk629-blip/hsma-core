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
| `hsma_inference_settlement_experiment.py` | 65×65 × 30 claims (settlement band, 3 epochs) | **GENUINE INFERENCE**: a dense net TRAINED in-run on the real scikit-learn `digits` dataset submits its int8-quantized first layer (field `a`) × the REAL input activations of 65 test images (field `b`); every output element independently re-computed mod p AND linked back to the model's integer pre-activations; all claims settled; per-epoch pool receipts captured; the **E+2 voice activation** observed live (`[useful] self voice = stake law: 50000 -> 100000`) |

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
| Claim decrees | 30 folded as 0xC1; **three epoch completions** driven by claim decrees — pi_E ACCEPT at epochs 0, 1, 2, 3 |
| Verifier pool receipt | `has=true, tier1_ok=1, tier2_ran=1, tier2_ok=1, macs_spent=274625, pass=true` (the receipt ChatGPT found missing in the Dec-2026 run — one audit per epoch lifecycle; the pool holds one claim per audit because the node proves exactly one GEMM per tick) |
| **E+2 voice activation** | `[useful] self voice = stake law: 50000 -> 100000` — bonds deposited at epoch 1 activated at epoch 3 (the stake law's lag), and the consensus voice followed the cluster cap (100,000) |

Honest gaps of this run (stated, not blurred): solo node (no multi-host
adversarial traffic); the pool audit ran at pool size 1 by the one-GEMM-per-tick
mechanics; the MSSC finality of the epoch headers was single-node (no fleet
vote spread); the readout layer W2 was NOT submitted (the proven GEMM is the
first dense layer's forward, not the full inference).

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
