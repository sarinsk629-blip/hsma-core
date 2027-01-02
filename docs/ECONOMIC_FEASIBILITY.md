# Economic feasibility of PoUW verification — P23

**Status:** measured on one CPU-only host (2 cores, Intel Xeon with SHA extensions, 7 GB RAM,
NumPy float64 BLAS at 47.8 to 156.7 GFLOP/s across n = 64 to 10,000). The P24 refresh
used source `e2181ea`. See the [large-claim](../examples/pouw_experiment/receipts/receipt_large_claim.json),
[cost-model](../examples/pouw_experiment/receipts/receipt_cost_model.json) and
[recompute](../examples/pouw_experiment/receipts/receipt_recompute_baselines.json) receipts.

**The question (external review, P23):** if proof verification is 9–43× slower than recomputing the
GEMM, what is the realistic path to an economically competitive PoUW — GPU-native verification,
batch verification, alternative proof systems — and is the gap solvable inside the current
architecture or does it need a redesign?

**The answer in one paragraph.** The "9–43×" compared the verifier against a float64 BLAS GEMM.
That number was answering the wrong question in two ways. (1) It was measured only below n = 256,
where nothing is at scale. (2) A float64 GEMM is not a recomputation of the claim: the claim is a
product over a 253-bit prime field, and an *exact* recomputation on the same BLAS costs about 240×
the float64 time for the multiplies alone (measured, verified against big-integer arithmetic). Against
every exact way of recomputing the claim, the verifier is already 15–634× cheaper at n = 1,024–2,048
and a modelled 93–3,200× at the 10,000 target. But the review's instinct is right in another
direction: a verifier that holds all the data can check the claim **exactly** with one private-coin
Freivalds round at a quarter to two-fifths of the sum-check's cost, so in the "verifier holds the data" regime the sum-check buys nothing economic.
Its economic case exists only where the verifier does **not** hold the data — and that requires a
succinct commitment (a multilinear PCS), which is a redesign of the binding layer, not of the
sum-check.

---

## 1. Why the project was stuck at 256 × 256

Three limits blocked the target and a fourth was mistaken for one; none is mathematical.

| # | Limit | Where | Why it existed | P23 |
|---|---|---|---|---|
| 1 | `n > 256` refused by the work API | `explorer.hpp` (`g_claim_n_max`) | "commit-then-deliver 6.11c is not implemented" — the rung was set by the node's own *recompute* budget (one 256³ field GEMM = 0.5 s) | `--claim-n-max N` (64..16,384), opt-in, default 256 (DEF-464) |
| 2 | `n > 64` needs a GPU, or the CPU-fold opt-in | `explorer.hpp` `cpu_fold_band_allowed` | 6.16: a CPU node stalls its heartbeat folding large claims | unchanged law; the opt-in band (`HSMA_TESTNET_CPU_FOLD=1`) now follows `--claim-n-max` and every response it touches says so |
| 3 | 16 MiB JSON ingest | `explorer.hpp` `INGEST_CAP` | a and b as hex are 2 × 64·n² characters: n ≈ 360 is the ceiling | `--ingest-cap-mb` **and** file delivery (DEF-465): `a_file`/`b_file`/`c_file`/`proof_file`, `weights_file`, `batch_files` |
| 4 | proof parser depth 24 variables | `proofserde.hpp` | a hostile-transcript bound that was read as a protocol limit; it never bound the target (n = 10,000 needs 14 variables; 24 admits n up to 16.7 million) | follows the band (27 above 4,096, the parser's memory bound) |

The 10,000 × 10,000 target is 3.2 GB per matrix as canonical bytes (6.4 GB as hex). It can never
ride JSON. With file delivery the pipeline is structurally open to it; what bounds it on this host is
proving time and memory, below.

## 2. What was demonstrated (the first claims above the ceiling)

One external-proof node (`--verify-mode external-proof --challenge-law sha2 --claim-n-max 4096
--large-claim-dir …`, `HSMA_TESTNET_CPU_FOLD=1`), an independent worker process, matrices
registered by file, claims delivered by file. The node never recomputes the product: `gemm_ms` and
`prove_ms` are 0 by design; `verify_ms` is its verification of the delivered proof.
The legacy receipt field `node.verify_s` stores milliseconds despite its suffix.
The worker's `gemm_s` and `prove_s` fields are in seconds.

| n | status | MACs credited | proof wire | **node verify** | worker field GEMM | worker prove | float64 GEMM (baseline receipt) |
|---|---|---|---|---|---|---|---|
| 256 | DONE, verified | 16,777,216 | 2,717 B | **20.2 ms** | 0.64 s | 0.02 s | 0.3 ms |
| 512 | DONE, verified | 134,217,728 | 3,005 B | **79.4 ms** | 6.25 s | 0.08 s | 3.0 ms |
| 1,024 | DONE, verified | 1,073,741,824 | 3,293 B | **378.1 ms** | 98.8 s | 0.37 s | 15.4 ms |
| 2,048 | DONE, verified | 8,589,934,592 | 3,581 B | **1,604.6 ms** | 1,018 s | 1.56 s | 118 ms |

The proof is 3.5 KiB at n = 2,048 for 8.6 billion multiply-accumulates.
The recorded heartbeat counter rose from 10 to 2,326 over the run.
The inputs are full-width field
elements (`--input-width full255`, DEF-471). At n = 256 the hex registration and
the file registration return the same `model_cid` and `dataset_cid` (the identity is the content,
not the transport).

## 3. Where the verifier's time goes

[economics_scale.cpp](../tools/economics_scale.cpp) builds a model from measured
components. Totals include direct evaluation, sum-check proving and verification,
and PCS opening and verification. Above n = 1,024 the component timings use a stand-in C.
The separate Freivalds checks use (A, I, A) at those sizes (DEF-474).
The enabled SHA-256 path uses measured dispatch (DEF-477). All times are in ms.

| n | 3 commitments | SHA-256 part | canonical strip | claim fold | witness fold | direct evaluation, sum-check and PCS | **model total (SHA-256 enabled)** | portable SHA-256 | default sponge |
|---|---|---|---|---|---|---|---|---|---|
| 256 | 8.2 | 5.3 | 1.6 | 4.0 | 5.0 | 1.6 | **18.8** | 39.7 | 2,668 |
| 512 | 33.3 | 19.8 | 5.9 | 16.1 | 21.3 | 2.1 | **72.7** | 153.4 | 10,755 |
| 1,024 | 138.3 | 77.8 | 23.6 | 63.8 | 125.4 | 2.8 | **330.4** | 651.5 | 42,987 |
| 2,048 | 617.0 | 353.9 | 95.7 | 255.6 | 557.5 | 4.3 | **1,434** | 2,601 | not timed |
| 4,096 | 2,727 | 1,517 | 373 | 1,021 | 2,543 | 7.1 | **6,298** | 11,110 | not timed |

- Direct evaluation, sum-check and PCS together took 1.6 to 7.1 ms in the displayed rows.
- At n = 1,024, SHA-256 accounts for 56% of commitment time and the canonical strip
  for 17%. The two folds together account for 57% of the enabled SHA-256 model total.
- The default sponge model total at n = 1,024 was 43.0 s, about 130 times the
  enabled SHA-256 total. Quadratic extrapolation gives about 68 minutes at n = 10,000.
- The verifier reads all elements of A, B and C. The displayed SHA-256 model totals
  increased by factors of 3.9 to 4.5 per doubling of n.

Across the four shared sizes from 256 to 2,048 the largest absolute difference
between the model total and node timing was 12.6% of the node timing.
The comparisons below use the opt-in `sha2` law for sum-check verification.

Two changes made in P23 are bit-identical and together halved verification (n = 256: 41.8 → 20.2 ms
on the node): the row-sum claim fold (n² instead of 2n² multiplies) and the hardware SHA-256 block
transform (953 vs 262 MB/s on a 64 MiB stream). `test_step88` pins both against the former formulas
and the P20 golden vectors.

## 4. The baselines, stated honestly

| Method | Exact for the claim? | n = 1,024 | n = 2,048 | n = 10,000 |
|---|---|---|---|---|
| float64 BLAS GEMM (numpy) | **no** for full-width elements — 253-bit products are not representable (it *is* exact for 16-bit inputs: 16.3 ms at n = 1,024) | 15.4 ms | 118 ms | 12.8 s (measured) |
| exact recompute, 17-bit limbs on the same BLAS (225 GEMMs + carries + the mod-p reduction) | yes (verified vs big integers) | 5.76 s (3.72 + 0.10 + 1.94) | ~38 s (modelled) | ~58 min (modelled) |
| exact recompute, the reference field GEMM (`pouw::gemm`, what the worker runs) | yes | 98.8 s | 1,018 s | ~33 h (modelled from 8.4 M MAC/s) |
| Freivalds, one private-coin round (r from the OS CSPRNG; the verifier holds A, B, C) | yes, error 1/p | 120.1 ms | 419.3 ms | ~9.7 s (modelled) |
| Freivalds, Fiat–Shamir (hashes A, B, C to derive r; with A's and B's commitments cached: 166.6 ms / 611.7 ms) | yes, error 1/p | 257.2 ms | 1,014 ms | — |
| **sum-check verification (this protocol; verifier holds A, B, C)** | yes, error ≈ 2⁻²⁵³ | **378.1 ms** | **1,604.6 ms** | **~38 s (modelled)** |

"Modelled" rows scale a measured row by the known n² or n³ law (the verifier and the private-coin
Freivalds from n = 4,096; the exact recompute's GEMMs by n³ and its reduction by n² from n = 1,024;
the reference worker from its 8.4 M MAC/s at n = 2,048); the receipts carry the measured rows. The
limb method's 225 GEMMs cost 241× the float64 time at n = 1,024 (3.72 s vs 15.4 ms); with the carry
pass and the mod-p reduction the exact recompute is 5.76 s. Above n = 1,024 the cost tool has no n³
product, so it times the Freivalds checks on the honest triple (A, I, A) (DEF-474).

Reading the table:

1. **Against an exact recomputation of the claim, verification wins everywhere, by a lot.** At
   n = 1,024 it is 15× cheaper than the fastest exact recompute this host can do with BLAS and 261×
   cheaper than the reference worker; at 2,048, 23× and 634×. At the 10,000 target it is a modelled
   93× and 3,200×. The old "9–43× slower" was an artefact of comparing against an inexact float
   product at sizes where nothing is at scale.
2. **Against float64, verification is still ~25× slower at n = 1,024 and ~3× at 10,000**, and the
   crossover is near n ≈ 25,000. That matters when the useful work is *quantized* inference: for
   8- or 16-bit values (`n * 65,535² ≤ 2⁵³ < p` for all `n ≤ 2,097,215`) a float64 (or int64) GEMM
   computes the **exact** `F_p` integer result directly (`large_claim_experiment.py` now separates
   `--input-width full255` from `u16` and `quant_int8`, DEF-471), so for bounded integers recompute
   really is that cheap. For full-width 255-bit field elements (populate all 15 17-bit limbs, carry
   past bit 493, and include final `mod p` reduction inside `exact_limb_total_ms`, DEF-471) float64
   is unusable and the verifier wins by one to two orders of magnitude.
3. **Against Freivalds, the sum-check loses 2.7–3.9× against a private-coin local check** (2.7× at
   n = 256, 3.1× at 1,024, 3.8× at 2,048, 3.9× at 4,096). For a verifier that already holds
   `(A, B, C)` locally, one verifier-private CSPRNG Freivalds round (`pouw::verify_freivalds_csprng`,
   `r ←$ F_p^n` from OS entropy, unconditional soundness error `1/p`, DEF-469) checks the statement
   without hashing the matrices at a quarter to two-fifths of the sum-check's cost. A deterministic non-interactive Fiat–Shamir Freivalds check (`pouw::verify_freivalds_fs`)
   must first hash `(A, B, C)` to derive commitment-bound challenges (unless `comA, comB` are cached
   at registration via `verify_freivalds_fs_precommitted`); a fixed public vector has zero soundness
   against nullspace forgeries (`D·r = 0`).

## 5. The three proposals from the review

| Proposal | What it buys | Verdict |
|---|---|---|
| **GPU-native verification** | Parallel hashing and matrix operations could accelerate verification and recomputation. The CPU data cannot establish a GPU crossover. | The earlier 50 to 100 times GPU estimate is unverified. At n = 1,024 the CPU worker time divided by limb GEMM time is about 27, or 17.2 including carries and reduction (98.8 s / 5.76 s). |
| **Batch verification** | Claims that share a model re-hash the model every time. Caching the model's commitment at registration removes one of the three commitments per claim: a measured 15% of total verification at n = 4,096 (914 of 6,298 ms). | Cheap, correct, small. Listed in the roadmap; not worth a verifier-API change on its own. |
| **Smaller fields** | A 64-bit field cuts the per-multiply constant ~4× and the hashed bytes 4×. It changes the claim's arithmetic and every golden vector. | A new law, not an optimisation. Review-gated. |
| **Alternative proof systems** | A sum-check with a **succinct polynomial commitment** (KZG / WHIR / FRI-based multilinear) makes the verifier's cost independent of n²: it checks openings at the challenge point instead of folding and hashing the arrays. The proof stays a few KB; the verifier stops reading the data. | **This is the real path.** See section 6. |

## 6. The verdict: solvable inside the current architecture, or a redesign?

The verifier does Θ(n²) work because the current binding is "hash every element, then fold every
element". Inside that architecture:

- verification beats every *exact* recompute of a full-width claim, at every size measured;
- verification cannot beat a private-coin Freivalds round (same data, same exactness, a quarter to two-fifths of the cost);
- verification cannot beat a quantized recompute below n ≈ 25,000.

So the gap in the review's question — "verification slower than recomputation" — is solvable
**only by changing what the verifier must hold.** The sum-check itself is already succinct (3.5 KB,
11 rounds at n = 2,048). What is not succinct is the binding of the witness to the claim. The
redesign is contained: replace `array_commit` (a hash of all bytes) and `fold_witness` (the
verifier's own fold) with a multilinear polynomial commitment and an opening proof at the challenge
point. The prover then proves `A~(r_a)`, `B~(r_b)` against commitments of 32 bytes; the verifier
checks the openings in O(log n) hashes and never touches the n² elements. This is the deferred
DEC-063/DEC-071 commitment layer (the `pcs::open_2_at` / `verify_at` seam already exists and is
where the opening goes).

In that regime the economics invert: the verifier's cost is milliseconds and constant in n, the
data it must receive is a few KB instead of 9.6 GB at 10,000, and the only remaining cost is the
prover's n³ work — which is the useful work being paid for.

## 7. The roadmap, in order

1. **Done (P23):** the four 256 limits lifted behind opt-in flags; file delivery for claims and
   registration; bit-identical verifier work halved; the cost model and the honest baselines.
2. **Next (small, no new law):** cache the registered model's commitment (one of three
   commitments per claim, about 15% of the model total at n = 4,096) and hash the canonical bytes the node
   already holds instead of re-stripping the Montgomery form (6%). Together about a fifth of the
   verifier's time, by the component model.
3. **Next (a new verification law, review-gated):** a Freivalds fast lane for fleet nodes that
   hold the data — exact, 1/p, 4× cheaper than the sum-check — with the sum-check kept as the
   anchor check and the bridge to succinctness.
4. **The redesign:** a succinct multilinear commitment at the `pcs::` seam (DEC-063/071), with
   the sum-check unchanged; then the 10,000 × 10,000 claim is verified from a 32-byte model
   commitment, a 32-byte batch commitment and a proof of a few KB.
5. **The prover:** a limb-decomposed GEMM backend (the exact limb method's 225 GEMMs take 3.72 s
   where the reference field GEMM takes 98.8 s at n = 1,024 — 27×) and a GPU backend for the field
   GEMM. A proof in minutes at n = 10,000 is an unverified target.

## 8. Honest scope

One host, one kernel, CPU-only, a testnet node under the explicit CPU-fold opt-in. The node and the
worker share a host. The receipts identify the clean source at `e2181ea`. Sections 2 to 4
distinguish node samples, component models and extrapolations. numpy float64 is a throughput reference and is **not** an exact check of the
modular claim for full-width elements; the exact limb method was verified against Python big integers
at n = 12 and timed up to n = 1,024. The reference worker was timed up to n = 2,048.
Larger recompute times for these methods are estimates. The n = 10,000 verifier and Freivalds rows are modelled from n = 4,096 by
the n² law (three 3.2 GB matrices do not fit beside the fold arrays on a 7 GB host). No claim is
made about GPU numbers, which were not measured here.
