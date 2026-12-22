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
