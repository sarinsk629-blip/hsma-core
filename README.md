<div align="center">

# 🧬 HSMA — Holographic Spin-Manifold Architecture

### *Not a blockchain. Not a DAG. A new category of distributed ledger.*

**A verified Distributed AI computation protocol where consensus weight derives from verified AI inference,
the mempool is threshold-encrypted before ordering (its genesis committee
key is beacon-derived and public — DEF-486; confidentiality arrives with a
private deal or live DKG rotation),
and entire epochs compress into a 5,488-byte recursive proof —
1.9 KB at testnet scale, logarithmic in state width, 2.2 ms to verify.**

<br>

## ✅ THE VERIFICATION GATE

[![CI Gate](https://img.shields.io/github/actions/workflow/status/sarinsk629-blip/hsma-core/gate.yml?style=for-the-badge&label=CI%20GATE&logo=githubactions&logoColor=white)](https://github.com/sarinsk629-blip/hsma-core/actions/workflows/gate.yml)
[![Gate](https://img.shields.io/badge/GATE-89%2F89%20PASSING-brightgreen?style=for-the-badge)](https://github.com/sarinsk629-blip/hsma-core/actions/workflows/gate.yml)

*Every push runs the full gate: a clean-first build, the canonical-at-rest and ALL-OK
diagnostics, and the complete 88-test conformance suite. Green means it ran on this exact commit.*

<br>

[![Decisions](https://img.shields.io/badge/decisions-199-blue?style=for-the-badge)](docs/DECISIONS.md)
[![Defects Owned](https://img.shields.io/badge/defects_owned-159-red?style=for-the-badge)](docs/DECISIONS.md)
[![Laws](https://img.shields.io/badge/laws-258-orange?style=for-the-badge)](docs/DECISIONS.md)
[![Headers](https://img.shields.io/badge/headers-72-blueviolet?style=for-the-badge)]
[![π_E](https://img.shields.io/badge/π_E-5,488B_tau_free_measured-brightgreen?style=for-the-badge)]
[![License](https://img.shields.io/badge/node-AGPL_v3-blue?style=for-the-badge)](LICENSE)
[![License](https://img.shields.io/badge/library-MIT-green?style=for-the-badge)](LICENSES/MIT.txt)

**Built by one person. 159 defects owned. Zero hiding.**

> **NUMERICAL QUALIFICATION — read this before any accuracy or economics number.** Every nonlinear hop below is an EXACT INTEGER LAW (float-free, DEC-090). Its output equals the float reference to within **≤ 1 LSB** (LayerNorm/RMSNorm: 1/2^15 of unit scale; GELU: ≤ 0.75 LSB; softmax: the 2^15-scaled rounding) **ONLY inside its certified domain** — row/column inputs |s| < 2^32 for the norms, |s| < 2^28 for the GELU, integer logits with the table ending 64 nats below the maximum for the attention softmax. Outside the domain an op emits its NAMED DEGENERATE marker (an all-zero row/column), never an approximation; a client must assert the domain before consuming a derivation. The attention law's resolution is ONE NAT by construction. The models are quantization-aware-trained under these exact laws (CA-R415), so a verified result is the exact integer forward pass of the trained model — and every accuracy figure on this page is LOCAL CONTEXT (a small digits model), not a benchmark of any commercial model.

<br>

[📄 Whitepaper](https://github.com/sarinsk629-blip/hsma-core/releases/download/v4.0-whitepaper/Whitepaper_HSMA___Core_Ultimate.pdf) •
[📝 LaTeX Source](docs/whitepaper_v4.tex) •
[📊 Decision Ledger](docs/DECISIONS.md) •
[🛡️ Threat Model](docs/POUW_THREAT_MODEL.md) •
[📨 Review Packet](docs/PROTOCOL_REVIEW_PACKET.md) •
[🌐 Landing Page](https://sarinsk629-blip.github.io/hsma-core/)

🤝 **Join the Community**

[![Telegram](https://img.shields.io/badge/Telegram-Group-26A5E4?style=for-the-badge&logo=telegram&logoColor=white)](https://t.me/hsmaCoreFounder)
[![Channel](https://img.shields.io/badge/Telegram-Channel-26A5E4?style=for-the-badge&logo=telegram&logoColor=white)](https://t.me/hsmaFounder)
[![Discord](https://img.shields.io/badge/Discord-Server-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/m4ptAEXkgS)
[![WhatsApp](https://img.shields.io/badge/WhatsApp-Group-25D366?style=for-the-badge&logo=whatsapp&logoColor=white)](https://chat.whatsapp.com/JvUFmzMJzFo6BV5xH2JqXw?s=cl&p=a&mlu=4&ilr=4)
[![X](https://img.shields.io/badge/Twitter%2FX-%40hsmaFounder-000000?style=for-the-badge&logo=x&logoColor=white)](https://x.com/hsmaFounder)

</div>

---

## ⚡ Verify It Yourself

No external dependencies. No libraries. No trust required. Every constant is mechanically
derived; every defect is owned. One command, one gate:

```bash
git clone https://github.com/sarinsk629-blip/hsma-core.git
cd hsma-core
./scripts/gate.sh
```

```
→ golden headers generated (determinism-proven: two-run byte-identical)
→ clean-first parallel build · diag5 canonical-at-rest · diag6 ALL-OK
→ 83-test conformance suite (parallel, per-test timeout nets) — GATE GREEN
```

> If the gate runs GREEN on your machine, star the repo — that is how independent research gets seen.
> **No token. No sale. No premine.** Economics will be designed with contributors, not for them.

---

## 🏛️ The Four Pillars

| | Pillar | The one-line law |
|---|---|---|
| 🔬 | **Verifiable AI Inference (PoUW)** | Consensus weight derives from **verified AI computation** — matrix work checked by a sum-check and by a direct product test, not wasted energy or capital |
| 🗳️ | **Metastable Sub-Sampled Consensus** | Weight-proportional sampling with **structural quorum impossibility** (ε = 0, not improbable) |
| 🔒 | **Threshold-Encrypted Mempool** | Ordering commits before decryption exists — and the genesis committee key is beacon-derived and **public**, so pre-decryption confidentiality arrives with a private deal or live DKG (DEF-486) |
| 📐 | **Holographic State Folding** | Entire epochs fold into a **41-byte O(1) accumulator** and a 5,488-byte τ-free π_E that verifies in 2.2 ms |

---

## 🔬 The AI Verification Pillar — Proof-Carrying Inference

This is the pillar under active construction. Its proof path accepted wrong outputs until the
external review of 2027-01-02 (DEF-478, DEF-479); those attacks are regression tests now
(`conformance/test_step91`), and no human cryptographer has reviewed the path.

**The arithmetic is EXACT field arithmetic (F_p), not floating point.** AI layers ride
int8-quantized weights over integer inputs, so the field computation IS the model's true
integer forward pass — the receipts link every output element to the model's pre-activations.
This is deliberately NOT an FP16/FP32 GPU benchmark and must never be read as one.

**The forward pass is verified hop by hop** (the node recomputes or re-derives each hop; a delivered proof is checked by the sum-check and by a direct product test):

| Hop | Law | What the node enforces |
|---|---|---|
| Layer-1 / readout GEMMs | DEF-426/427/429 | content identity settles once; registered-model + dataset provenance; the SEMANTIC m·n·n credit (42,250 real MACs, not the padded 274,625) |
| ReLU hop | DEF-428 | derived from the **node-verified** result — committed under identity/relu/transpose at settlement |
| Attention Q/K/V + scores | DEF-428 | BOTH chain edges node-enforced (transpose + identity); tamper, op-confusion, duplicates all rejected |
| **Softmax hop** | **DEF-431** | the certified quantized-softmax (exact integer law, float-free) **re-derived BY THE NODE** — P13's client-pinned residual closed |
| **LayerNorm hop (row-wise)** | **DEF-433 v2 / DEF-434** | the certified integer law on each ROW of the verified result (conventional algebra; commitment domain versioned to /v2). In the model convention a row is one feature across the batch — the AXIS LAW (CA-R409) says so |
| **Per-sample LayerNorm + affine** | **DEF-435** | the conventional **model** LayerNorm: the same exact law on each SAMPLE's feature vector, with **gamma/beta bound to the model commitment** (`MODEL/v2` cid) — re-derived by the node from the verified parent and the MODEL's parameters; axis confusion, a tampered gamma and an affine-free parent are each refused by name |
| **tanh-GELU / RMSNorm / rotary** | **DEF-438** | exact integer laws (deviation ≤ 0.75 LSB from float64 inside the certified domain; a named DEGENERATE marker outside it) on the ROW or the SAMPLE axis; rotary positions from certified tables; all re-derived BY THE NODE from the verified parent |
| **Attention softmax + residual** | **DEF-438** | softmax(⌊S/2^32⌋) + I: the certified DEF-431 law over INTEGER logits (one nat of resolution BY LAW) with the identity residual as a unary op |
| **A transformer block, trained under the laws** | **DEF-438 / CA-R415** | embedding → Q/K → rotary → scores → softmax+I → RMSNorm(γ1,β1) → GELU MLP → RMSNorm(γ2,β2) → pooling → readout as NINE node-enforced claims on the recompute node AND the external-proof verifier, every result equal to an independent integer oracle; the model is quantization-aware-trained so the verified integer model IS the trained model |
| **Durable journal, fail-closed** | **DEF-443** | every write/flush/sync checked; the chain advances only after fsync; ONE record per settlement written BEFORE any registry; a failed record refuses credit and poisons the journal; compaction by one atomic snapshot; a full disk measured live |
| **Signed content decree** | **DEF-445** | the decree's digest covers its content; the settler signs with its committee share; the receiver attributes by one pairing; forged or unsigned decrees are dropped (the suppression attack, measured); peers that reconnect are told |
| **Challenge law (opt-in)** | **DEF-446** | `--challenge-law sha2`: SHA-256 array commitments instead of the Poseidon sponge (99% of the old verifier cost); the default is bit-identical |
| **Model side** | **DEF-439** | `model_side` declares which operand the registered model is; binding and provenance are derived under it at admission AND settlement |
| **Durable registry journal** | **DEF-440** | opt-in `--registry-law journal`: hash-chained records replayed at boot; torn tail truncated and counted; a broken chain refuses to boot; the default stays volatile |
| **Content decree law** | **DEF-441** | opt-in `--decree-law content`: the content id rides the claim decree, the settling node gossips it, a receiving node marks the content settled-on-a-peer and refuses it (409); the race is measured, not claimed |
| **Trained multi-layer inference** | **DEF-435** | trained W1 → per-sample LayerNorm(γ,β) → trained W2 → final logits: every hop consumes the preceding layer's **node-verified** output and the **final logits equal an independent integer oracle** |
| **Worker ≠ Verifier** | CA-R405 | an independent worker process computes + proves; the node in `--verify-mode external-proof` runs the FULL v2 chain and **never recomputes** (gemm_ms=0, prove_ms=0 BY DESIGN) |
| **Parser & resources** | DEF-432 | the transcript dims are DERIVED from the shape (a ~213 B blob once demanded ~687 GB — fixed, fuzz-walled, survived by a live node); 1 MiB blob cap; bounded queue |
| **Registry bounds** | DEF-430 | commitment follows credit; cap + per-epoch quota + retention — loud refusals, /verifier counters |
| **Receipt provenance** | CA-R404 | every receipt binds commit + dirty-tree + build + compiler + binary hash + commands |

**Measured economics, honestly labeled** (CA-R403): gemm recompute / proof generation /
crypto verification separated per claim — 21.8 / 351.9 / 353.3 ms at 65³, 176.6 / 1365 / 1359 ms
at 128³; proof structural size 512 B at 7 rounds, wire size ~2.5 KB. The finding stands: at
CPU-band sizes proof work dominates recompute — the economics engineering (not bigger
matrices) is the next milestone.

**Every claim above has a live receipt** under `examples/pouw_experiment/receipts/`
(15 receipts, each CA-R404-bound to the exact source commit that produced it).

---

## 📜 Versioned Evidence — what a green gate means, per milestone

Every milestone is pinned to its commit and reproducible with one command. Newest first:

<details open>
<summary><b>Click for the complete milestone evidence table (P5 → P20)</b></summary>

| Milestone | Commit | Command | Expected |
|-----------|--------|---------|----------|
| **P26** | THIS release | `./scripts/gate.sh` | **THE EPOCH PROOF'S STATEMENT BINDING + THE MEMPOOL'S HONEST SCOPE (DEF-484/485):** the outside review showed that the epoch proof never named the ledger it was about — `wrap_verify` accepted any self-consistent proof (its model: 400 of 400 forged proofs; now 0 of 400, `test_step92`), the statement is an input of the verifier (CA-R448), and a received header's binding tail must equal THIS node's own ledger. The mempool's genesis committee key is beacon-derived and public (DEF-486): the boot line says so, and the README no longer claims pre-decryption confidentiality before a private deal or live DKG. |
| **P25** | `66a2339` | `git checkout 66a2339 && ./scripts/gate.sh` | **THE EXTERNAL REVIEW OF THE PROOF PATH, FIXED (DEF-478 to DEF-483):** an outside review showed that a wrong output settled for full credit on an external-proof node (the challenge `gamma` ignored the output commitment), that a zero-round transcript verified a rank-1 stand-in, that the Pedersen bases had public discrete logs, that one sharded block in sixteen passed and that a model commitment opened to any digest. All five attacks are reproduced on `5d51b57` and rejected now; `test_step91` keeps them; both challenges derive from all three commitments; the verifier gained a transcript-shape gate and a direct Freivalds check; the bases are hash-to-curve points; the model commitment is SHA-256. Open: a human cryptographer's review of the soundness statement. |
| **P24** | `e2181ea` | `git checkout e2181ea && ./scripts/gate.sh` | **THE RED GATES, FOUND AND FIXED (DEF-477):** since P23 the gate failed whenever a run landed on an Intel Xeon 6975P-C host — `test_step67`'s fold took 2,311 ms per fold instead of 107 ms. The cause was P23's own hardware SHA-256 path: it was chosen whenever the CPU advertised the SHA extensions, and on those Intel hosts the instructions run at 9–11 MB/s — 30× SLOWER than the portable code — while on the AMD hosts they reach ~1,250 MB/s. The fold hashes ~23 MB per fold; at 9 MB/s that is the whole slow mode. The transform is now chosen by MEASUREMENT on the running machine (both compute the same function; `test_step88` proves it), the test records its host and raw operation rates (DEF-476), and the fold no longer re-faults 40 MB of memory on every fold (DEF-475: 4.8 million page faults per epoch removed, fold 73 → 63 s) — a real inefficiency found on the way, though not the cause. **SOUNDNESS, PARSER COMPLETENESS, SECURE FREIVALDS & HONEST P23 BASELINES (`test_step90`, DEF-467..471):** (1) WHIR `wrap_verify` pins `T1.d = 1`, `T2.d = 2`, and the bilinear batch claim `T2.claims[0] = ∑ w_j · ood_j` (closing zero-witness and degree-confusion OOD forgeries with zero golden-vector change) and bounds `wire_decode` before `resize()` (closing a 168-B `nv = 0xFFFFFFFF` OOM bomb); (2) `sc::verify` / `pcs::verify` close the `nv = 0` (`inner = 1`) rejection-sentinel collision with `ACCEPT` and enforce vector arities, while `proofserde::parse_gemm_proof_v2` restores completeness and Python parity for `inner ∈ {1, 2}`; (3) float-free commitment-bound Fiat-Shamir and OS-CSPRNG field Freivalds (`pouw::verify_freivalds_fs`, `verify_freivalds_csprng`) replace predictable fixed vectors in `tools/economics_scale.cpp`; (4) `explorer.hpp` quotes `batch_files` 400 JSON errors, enforces `lstat`/`O_NOFOLLOW` regular-file + pre-allocation byte caps and RFC-8259 whitespace parity on `*_file`, and `verifier::verify_pool` counts duplicate claims across the full raised `--claim-n-max` band; (5) `recompute_baselines.py` samples full-width 255-bit `[0, p)` elements (all 15 limbs non-zero, carries > 493 bits, and `mod p` reduction timed inside `exact_limb_total_ms`), `large_claim_experiment.py` separates `--input-width full255` from exact IEEE-754 bounded-integer modes (`u16`, `quant_int8`), and `Dockerfile` builds cleanly on `ubuntu:24.04` (CMake 3.28 + `curl` healthcheck). **88/88 ctest** |
| **P23** | `e4daffd` | `./scripts/gate.sh` | **AN ECONOMIC-FEASIBILITY MILESTONE: THE 256×256 CEILING IS LIFTED AND THE "VERIFICATION COSTS MORE THAN RECOMPUTE" CLAIM IS CORRECTED.** WHY 256: four stacked limits, none mathematical — the work API refused n > 256, the CPU-fold band stopped at 256, a 16 MiB JSON ingest capped hex at n ≈ 360 — and the proof parser's hostile-transcript bound (24 variables) had been read as a protocol limit although it never bound the target (DEF-464). LIFTED, OPT-IN, DEFAULTS UNCHANGED: `--claim-n-max` (to 16,384), `--ingest-cap-mb`, and FILE DELIVERY (DEF-465: `a_file`/`b_file`/`c_file`/`proof_file`, `weights_file`, `batch_files` — plain names inside one directory; the 10,000 target is 3.2 GB per matrix and can never ride JSON); hex and file registration return the SAME content ids; every refusal is a fail-closed 400. **THE FIRST CLAIMS ABOVE THE CEILING, END TO END:** n = 256 / 512 / 1,024 / 2,048 all verified by a node that never recomputes — 8,589,934,592 MACs credited at 2,048 (512× the old ceiling), proof wire 3.6 KB, node verification 20.2 / 79.4 / 378.1 / 1,604.6 ms. BIT-IDENTICAL VERIFIER WORK, HALVED (DEF-463/466, `test_step88`): the row-sum claim fold (n² instead of 2n² field multiplies) and a runtime-dispatched hardware SHA-256 block transform (953 vs 262 MB/s) — proven equal to the former formulas on every padding class and on the P20 golden vectors. **THE CORRECTED ECONOMICS (`docs/ECONOMIC_FEASIBILITY.md`):** the old "9–43× slower than recompute" compared the verifier with a float64 BLAS GEMM, which does not compute the claim (a product over a 253-bit field; an exact recompute on the same BLAS costs 254× more, verified against big integers). Against every EXACT recompute the verifier is 15–634× cheaper at n = 1,024–2,048 (261× vs the reference worker at 1,024: 0.38 s vs 99 s) and a modelled 93–3,200× at 10,000. Stated against the review: GPU verification moves throughput, not the crossover; batching (a model-commitment cache) saves a measured 14%; smaller fields are a new law; **the real path is a succinct multilinear commitment (the deferred DEC-063/071 `pcs::` seam)** — because a verifier that holds the data can check the same claim exactly with one Freivalds round at a quarter of the sum-check's cost (measured), so the sum-check's economic case exists only where the verifier does NOT hold the data. **87/87 ctest**; still ONE kernel; the 10,000 claim is modelled from n = 4,096 (the reference field GEMM would take ~33 h on this host); no GPU was measured |
| **P22** | `bb29b83` | `git checkout bb29b83 && ./scripts/gate.sh` | **AN ADVERSARIAL CAMPAIGN, RUN ON THE P21 TREE FIRST: what broke, what was fixed, what is only detected.** BROKE AND FIXED: the P21 Python verifier ACCEPTED a coordinated forged output (an honest sum-check for A·B with the output claim of a false C′) under both laws — the C++ refused it; one missing check, now a permanent coordinated-attack regression (DEF-457). content-v2 had NEVER carried a decree between two nodes (the sender signed the 43-B legacy form; a 205-B wire; every receiver refused) and its chain-tip rule refused both decrees after a simultaneous settlement — both fixed, measured (DEF-462). BROKE, NOW DETECTED, NOT REVERTED: two partitioned nodes both credit the same computation and both credits survive reconnect and a SIGKILL+restart; the conflict was INVISIBLE because both nodes build byte-identical decrees for work_id 1 (DEF-454/459: conflicts 0/0 → 1/1). PROPOSED, OPT-IN, REVIEW-GATED: `--settle-law elected` makes the right to settle a pure function of the content and the committee — under a real partition both nodes REFUSE, and a four-node barrier fleet credits nobody (DEF-460; the trade is liveness, packet Q23). MEASURED, STATED: 1 of 4 identity manipulations earns a second full credit (the transposed operands); SIGKILL at four boundaries → zero or exactly one credit; every resource vector refused with memory bounded; a replayed signed decree refused 557 times out of 557. CORRECTED: the wrong-output soundness bound is 510/p at 256², not 16/p (DEF-458; the 128-bit claim is unchanged) — **85/85 ctest**; still ONE kernel; the credit is not reverted on a detected conflict; member keys remain Sybil-open |
| **P21** | `4adedf0` | `git checkout 4adedf0 && ./scripts/gate.sh` | **A CORRECTNESS-AND-INDEPENDENT-VERIFICATION MILESTONE: the Stage-1 source audit (three independent read-only audits of the P20 settlement transaction, the snapshot protocol and the identity laws) + a CRITICAL P20 REGRESSION FIXED (DEF-451: an early `return` made the epoch-completion block unreachable — `current_epoch` never advanced; the fleet now shows the clock ticking) + the AUTHENTICATED DECREE (DEF-450, `--decree-law content-v2`: tag, epoch, signer and chain tip INSIDE the signature; a stale, wrong-tip or unsigned decree is refused by a live node and marks nothing; replay protection by construction, not by a 256-entry cache) + the PROOF SPECIFICATION for an independent cryptographer (`docs/POUW_PROOF_SPEC.md`: the statement, the reduction, the transcript, a **128-bit** soundness budget with its assumptions named) + the INDEPENDENT PYTHON VERIFIER (DEF-448: shares no code with the C++; agrees on every golden vector and on **1,278 mutated proofs — zero accepted, zero disagreement**, DEF-449) + the identity specification (`docs/CONTENT_IDENTITY_SPEC.md`: ONE credit identity, stated once; the Python mirror agrees) + the snapshot durability law (DEF-452: every step checked, a failed reopen poisons instead of crediting memory-only, a torn `.tmp` never wins recovery) — **84/84 ctest**; the external audit's P21 priorities P0.1–P0.5 and P1.1–P1.5 (the cross-node race, the physical multi-machine run and the demand record remain open and stated) |
| **P20** | `15ae936` | `git checkout 15ae936 && ./scripts/gate.sh` | **A SECURITY-AND-ECONOMICS MILESTONE: the durable journal FAIL-CLOSED (DEF-443: a full disk refuses credit, never acknowledges a settlement without its durable record; one atomic record per settlement; compaction by snapshot; 200,000 records replay in ~270 ms) + the WHOLE-PATH REVIEW's thirteen findings owned (DEF-444: a CRITICAL double-credit under strict policy closed, a rollback deadlock removed, 75% of claim digests no longer fold as zero) + the content decree BOUND, SIGNED and ATTRIBUTED (DEF-445: a forged or unsigned decree cannot suppress legitimate content — measured; store-and-forward; the race detected) + the opt-in sha2 challenge law (DEF-446: verification 329 -> 9.8 ms at n = 65, still slower than recomputation — stated) — the external audit's P20 priorities A, B, C and D |
| **P19** | `1e5699e` | `git checkout 1e5699e && ./scripts/gate.sh` | **the CERTIFIED TRANSFORMER OPS (DEF-438: tanh-GELU, RMSNorm on both axes with model-bound affine, rotary embedding with SHA256-pinned tables, the attention softmax over integer logits + residual) with a model TRAINED UNDER THE LAWS (95.11% exact-integer vs 95.78% float reference) + the model side (DEF-439) + the DURABLE REGISTRY JOURNAL (DEF-440: a SIGKILLed journal-law node refuses the already-settled content and still honours the pre-crash chain parent) + the CONTENT DECREE LAW with its wire sender (DEF-441: a peer's settled content is refused 409 in 1.0 s; the race and the volatile default MEASURED) + the verifier economics (DEF-442 / receipt_verification_economics) — the external audit's P19 priorities 1, 2 and 4 executed behind opt-in default-off flags at the director's direction; two physical machines remain open |
| **P18** | `317f99a` | `git checkout 317f99a && ./scripts/gate.sh` | **the per-sample LayerNorm + gamma/beta bound to the model commitment + THE AXIS LAW (DEF-435) + five owned defects (DEF-436) + the trained multi-layer inference whose final logits equal an independent oracle + the namespace-isolated fleet** — the external audit's P18 priorities executed, on a finding the audits did not make: the earlier LayerNorm hop normalized each feature across the BATCH (the right formula on the wrong axis for a model) |
| **P17** | `9eee254` | `git checkout 9eee254 && ./scripts/gate.sh` | **the LayerNorm-consuming chain + the reproducible numerical survey + the named degenerate status + the formal bounds + the scheduled CI fuzz campaign** — a chain-integrity demonstration of the ROW-WISE op (qualified at P18: batch-axis in the model convention) |
| **P16** | `5b36688` | `git checkout 5b36688 && ./scripts/gate.sh` | **the LayerNorm CORRECTION (DEF-434 — the external audit's mathematical finding owned) + the receipt-terminology fix + the work-id-after-admission fix + the sanitizer/libFuzzer tooling + the LN numerical-survey artifact + the LN-CONSUMING inference chain** — the v1 normalizer sqrt(SS+n) was missing the per-row division (a custom row normalization, not LayerNorm); v2 restores y_i = delta_i/sqrt(SS/n + eps) exactly (the 2^32-precision integer root), the commitment domain bumped to /v2, the audit's example answered ([10,0,0,0] -> 1.565 = 7/sqrt(20), not 0.875), the float relation MEASURED in a committed reproducible survey (<= 1 LSB over 200 transformer-width rows, seed 7); ProofMetrics carries struct 512 / wire 2429 as two named numbers; the work id allocates only after admission; ASan+UBSan clean + the libFuzzer harness; **78/78 ctest**; receipts: receipt_layernorm_survey.json (the reproducible numerical survey) + receipt_layernorm_chain.json (the LN-CONSUMING inference chain: the node commits layernorm(verified L1), the child consumes it through the chain law, the probes refused) + the worker/verifier receipt regenerated with struct/wire correctly named |
| **P15** | `9699e73` | `./scripts/gate.sh` | **the external-proof parser law (DEF-432) + the resource bounds + the THREE-NODE fleet rehearsal + the certified LayerNorm (DEF-433)** — the external audit's CRITICAL finding (the untrusted tnv resize: ~687 GB from ~213 B, independently confirmed) fixed with the transcript-dimension law (tnv == kdim(inner), degree 2, exact-length); 1 MiB blob cap; `--queue-cap`; test_step79 is the fuzz wall, test_step80 pins the fifth op; **78/78 ctest**; live receipts: receipt_fleet_rehearsal.json (**8/8** — three peered nodes on three loopback IPs with independent keys, the split on fleet member B with gemm=0/prove=0, the T3 cross-node double-count measured LIVE, chain-registry node-locality measured live, the parser attack survived by a live node, the queue bound named its 429) + the split receipt regenerated at the P15 commit (9/9) |
| **P14** | `0a4a5ff` | `git checkout 0a4a5ff && ./scripts/gate.sh` | **the registry bounds (DEF-430) + the certified softmax (DEF-431) + the worker/verifier split (CA-R405) + the receipt provenance (CA-R404)** — test_step77 pins eligibility/cap/quota/retention fail-closed; test_step78 pins the certified quantized-softmax against Python mirrors; **76/76 ctest**; receipts: receipt_worker_verifier_split.json (9/9 — a separate worker process proves, the verifier settles with gemm_ms=0/prove_ms=0, one-byte tampers killed, a relu child re-derives against the externally-settled parent), receipt_attention_path.json (9/9 — the softmax edge node-enforced + both op confusions rejected), complete_model_v2 + benchmark_v2 regenerated |
| **P13** | `399d2e4` | `git checkout 399d2e4 && ./scripts/gate.sh` | **node-enforced graph integrity (DEF-428) + the semantic credit (DEF-429) + separated proof economics (CA-R403)** — test_step76 pins the chain/shape laws fail-closed with Python-mirror op-commitment fixtures; **74/74 ctest**; receipts: receipt_complete_model_v2.json (9/9 — the chain-isolation probe proves the chain law strictly stronger than provenance; the readout settles its real 42,250 MACs), receipt_pouw_benchmark_v2.json (4/4), receipt_attention_path.json (8/8) |
| **P12** | `f9218d8` | `git checkout f9218d8 && ./scripts/gate.sh` | **the complete two-layer model through the claim path + the measured economics** — receipt_complete_model.json (7/7 gates) + receipt_pouw_benchmark.json (the economics table, honestly labeled field arithmetic); **73/73 ctest** |
| **P11** | `679b8fd` | `git checkout 679b8fd && ./scripts/gate.sh` | **the demand-law conformance (test_step75)** — the P1/P2 identities pinned against hardcoded pure-Python mirror fixtures, the registration laws, the strict settlement matrix, the demand admission over the REAL serve_request; **73/73 ctest** |
| **P10 / P10-followup** | `ff04ae6` / `014464f` | `git checkout 014464f && ./scripts/gate.sh` | **duplicate-work resistance (DEF-426)** + the trivial-mutation probe (9 claims × 0.0237%-changed inputs earned 90% of an epoch — *unique ≠ useful*, MEASURED) + the two-operator rehearsal + `docs/ECONOMIC_USEFULNESS_DESIGN.md`; **72/72 ctest** |
| **P9** | `2c3cac6` | `git checkout 2c3cac6 && ./scripts/gate.sh` | **the first GENUINE INFERENCE through PoUW** — a dense net trained in-run on real scikit-learn digits; 126,750/126,750 elements independently matched mod-p; the pool receipt + E+2 voice activation captured |
| **P8** | `7522f02` | `git checkout 7522f02 && ./scripts/gate.sh` | **the four-pillar integration conformance (test_step72)** — one process, one epoch, every seam fail-closed: ceremony gates, configured-t threshold, order lock, content-bound fold, π_E binding, external-work settlement → consensus voice; **70/70 ctest** |
| **P7** | `9c26cd6` | `git checkout 9c26cd6 && ./scripts/gate.sh` | genuinely clean-first build of 76 programs, diag5 canonical-at-rest, diag6 ALL-OK, **69/69 ctest** — every conformance program the build makes is RUN |
| **P6** | `b102628` | `git checkout b102628 && ./scripts/gate.sh` | 47/47 ctest (step70 among them); 69 programs built, 21 not yet ctest-registered (fixed in P7) |
| **P5** | `ba42658` | `git checkout ba42658 && ./scripts/gate.sh` | 46/46 ctest |

</details>

---

## 🛡️ The Honest Remainder — what is NOT proven (stated, not hidden)

**The proof path has had no human cryptographic review.** Until 2027-01-02 it accepted wrong
outputs on external-proof nodes (DEF-478); the review that found this was an AI review, and the
attacks it listed are the attacks that are closed. The nonlinear layers and LogUp have not been
reviewed by anyone outside the project. A written soundness statement and a cryptographer's
review of it are the next milestones for this pillar, ahead of any new feature.

The chain commitment registry and the content registry are **node-LOCAL** — the restart
window (T2) and cross-node double-count (T3) stay OPEN until the 5.1–5.4 fleet path lands
**with** the independent reviewer's answers (Q1–Q14; `docs/PROTOCOL_REVIEW_PACKET.md` is the
reviewer's entry point). The fleet rehearsals (three loopback nodes; four nodes in separate
network + mount namespaces with real link-down partitions, netem impairment and a process
restart) measure T3 and the restart window live — they are boundaries, not claims; the
namespace fleet is still ONE kernel, so the two-PHYSICAL-machine run stays owned.
Nonlinear hops: softmax and LayerNorm on BOTH axes are node-enforced (DEF-431/433/435),
the per-sample LayerNorm carries model-bound gamma/beta, and a trained two-layer model runs
as a node-enforced chain whose final logits equal an independent integer oracle;
GELU/RMSNorm/rotary stay client-pinned — each future op must state its integer law AND its
axis first (the Q7 rule + CA-R409). External-proof settlement rests on the sum-check
soundness bound (≤ 2(n−1)/p — threat-model residual 7b). Registration is honestly Sybil-open
until the P1.5 identity/bond step; authenticated external demand (P3) is design space.
The proof-economics finding stands. The fleet-scale adversarial soak, GAP-09's human audit,
and the interactive production DKG remain open.

---

## 📊 The π_E Receipt — measured at BOTH scales

π_E is O(nv): it grows with the **logarithm** of the state width, not the constraint count.
The exact wire law (tau-free, DEF-404): **π_E = 256·nv + 624 bytes**.

| Component | Testnet (k=10, nv=5) | Production (k=476, nv=19) |
|---|---:|---:|
| Header (C, ood_commit, C2, v, fb_true) | 160 | 160 |
| T1 (opening transcript) | 744 | 2,536 |
| T2 (batched fold transcript) | 744 | 2,536 |
| OOD (8 evals) | 256 | 256 |
| **Total π_E (tau-free wire, MEASURED)** | **1,904** | **5,488** |
| **Verify** | <2 ms | **2.2 ms** |

> **Why it grew, and why that is the design working:** testnet state pads to 2⁵, production
> state to 2¹⁹ — 14 doublings × 256 B = +3,584 B, exactly 1,904 → 5,488. Meanwhile the proven
> constraints grew 800 rows → 67.1M rows (83,896×): the proof grew 3.4×. Each doubling of the
> chain costs +256 B — that is the whole succinctness claim, with receipts at both ends.
>
> **Verify without the witness.** The verifier recomputes the independent f_b identity
> without access to the prover's witness data; the wire drops tau entirely (DEF-404).

## 📈 Production Scale — measured from the actual COO (DEF-407)

| Component | Rows (per entry) |
|---|---:|
| f_exec transition | 8 |
| pt_hash (full Poseidon-3, domain-IV'd) | 1,088 |
| SMT opening × 2 (depth-64, FULL perm) | 139,906 |
| **Entry circuit (measured)** | **141,002** |
| **Monolith equivalent (× k=476)** | **67,116,952** |

> The real circuit is ~10× bigger than the reduced-permutation estimate — and it still
> folds inside the window: **k=476 in 117.4 s** (5.1× headroom on the 600 s epoch),
> 246.7 ms/fold, O(1) 41-byte accumulator, k=1024 in 250.1 s (per-fold FLAT). Linear in k —
> confirmed at k = 1, 5, 10, 50, 100, 476, 1024.

---

## 🎯 The Capstone — All Four Pillars in One Run

```
┌─────────────────────────────────────────────────────────────────┐
│          THE COMPLETE COMMIT-THEN-SIMULATE PIPELINE             │
├─────────────────────────────────────────────────────────────────┤
│  10 ENCRYPTED envelopes arrive (nobody can read them)           │
│  → ORDER COMMITTED (root=7ec2cd4c..., beacon-shuffled)          │
│    (the ordering is irreversible BEFORE any decryption exists)  │
│  → 10 THRESHOLD DECRYPTS (all tag OK)                           │
│  → 10 FOLDS (ALL SAT)                                           │
│  → π_E epoch 1: wrap_verify ACCEPT (stage=0)                    │
│  → PoUW epoch 1: 64³ GEMM ACCEPT, weight 262,144 MACs, 1185 ms  │
│                                                                 │
│  ALL FOUR PILLARS. ONE SYSTEM. ONE RECEIPT.                     │
└─────────────────────────────────────────────────────────────────┘
```

## 🔒 Security Properties

These are the values the composition arguments derive **from their stated inputs**. Two of those
inputs are not yet real: the epoch proof's statement binding and cross-node verification (DEF-484,
fixed at the library and header level in P26) and the committee's private keys (DEF-486 — the
genesis key is beacon-derived and public). Until those land, the table describes the design's
target, not an audited property; no human cryptographer has reviewed any of it.

| Property | Value | Mechanism |
|---|---|---|
| Adversarial Bound | f < 0.20 | 20% Byzantine weight tolerance |
| Quorum Forgery | **ε = 0** | Structural impossibility (φ_floor > f/α) — sampling-level, independent of the proof path |
| Committee Collusion | **Structurally zero** | m_adv ≤ 100 < t = 112 (with the genesis committee's public-key caveat, DEF-486) |
| Eclipse Divergence | **ε = 0** | INV-G3 containment |
| MEV Extraction | **ε = 0** | INV-M2-1: order-before-knowledge — requires the private committee keys (DEF-486) |
| System Soundness | ε_sys ≈ 2⁻¹¹⁰/epoch | The A6 composition theorem — assumes a bound epoch proof (DEF-484) |
| Annualized | ≈ 2⁻⁹⁴·³/year | Clears 2⁻⁸⁰ target with 14-bit margin |
| Slashing | 100% stake burn | For equivocation |
| Anti-Sybil | Cluster-level caps | With perjury-slashable attestations |

---

## 🗺️ The Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│   ENCRYPTED IN          ORDERED           DECRYPTED             │
│   ┌───────────┐        ┌───────────┐       ┌───────────┐       │
│   │ Envelope  │───────▶│ sort_key  │──────▶│ threshold │       │
│   │ {R,ct,tag}│        │ (beacon)  │       │ decrypt   │       │
│   └───────────┘        └───────────┘       └─────┬─────┘       │
│        nobody                     irreversible    │             │
│        can read                   before decrypt  │             │
│                                                   ▼             │
│   ┌───────────────────────────────────────────────────────┐     │
│   │              THE FOLD PIPELINE                         │     │
│   │   F_head ──▶ F_exec (×k) ──▶ F_close                   │     │
│   │   41-byte accumulator (O(1) in entries)                │     │
│   └───────────────────────────┬───────────────────────────┘     │
│                               ▼                                  │
│   ┌───────────────────────────────────────────────────────┐     │
│   │           π_E (5,488 bytes production)                 │     │
│   │   verifiable WITHOUT the witness                       │     │
│   │   2.2 ms verify · tau-free wire · O(log) size          │     │
│   └───────────────────────────┬───────────────────────────┘     │
│                               ▼                                  │
│   ┌───────────────────────────────────────────────────────┐     │
│   │              PoUW WEIGHT                               │     │
│   │   verified AI inference feeds MSSC sampling            │     │
│   └───────────────────────────────────────────────────────┘     │
└─────────────────────────────────────────────────────────────────┘
```

---

## 🔬 The Engineering Culture

<div align="center">

| 📊 | 🐛 | ⚖️ |
|:---:|:---:|:---:|
| **195** | **155** | **253** |

<sub>Counted from this tree, reproducibly: entries = `grep -c "^## DEF-" docs/DECISIONS.md` + `grep -c "^## DEC-" docs/DECISIONS.md`; owned defects = distinct `DEF-nnn` ids in the register; laws = distinct `CA-Rnnn` ids across `docs/`, `include/`, `conformance/` and `tools/`.</sub>
| Register Entries | Defects Owned | Laws |

</div>

- **An append-only decision ledger** — every supersession chain traceable, zero silent regressions
- **A bilingual golden-oracle system** — Python computes the truth, C++ reproduces it bit-for-bit, the goldens arbitrate
- **A review culture with a public ledger** — every review (including outside AI reviews) and every owned defect is recorded with a named fix and a generalizable law; the reviews to date are AI reviews, and no human cryptographer has audited the proof path
- **A byte-identical refactor discipline** — structure changes require byte-identical output proof
- **The pre-emit self-check law** — every golden emitter validates every receipt before writing
- **The domain law** — fe_mul computes a*b mod p, proven by three independent probes
- **Receipt provenance** — a receipt that cannot name the exact source that produced it is an anecdote wearing a commit badge (CA-R404)

<details>
<summary><b>📖 Selected Defect Narratives (the stories behind the numbers)</b></summary>

### DEF-183: The htonl Bug — Six Sessions of Silence

`connect_peer()` assigned a host-order IP to a network-order field without `htonl()`. The connect dialed **1.0.0.127** (byte-swapped) instead of 127.0.0.1. The bug was invisible for **six sessions** because the log printed the correct address — the display path and the use path diverged. Found by eliminating every other hypothesis. Fixed with one function call.

> **CA-R180:** Printed correctness is not wire correctness.

### DEF-206: The Stale Assertion — Six Gates of Silence

The sumcheck conformance test expected `== nv` (the ACCEPT code) on a tampered-final transcript — it *encoded* DEF-163's collision as correct behavior. The contradiction slept through **six 34/34 gates** because a stale binary was never rebuilt. The migration's forced rebuild exposed it.

> **CA-R194:** A 'supersedes' claim triggers a consumer audit of the superseded convention.

### DEF-218: The Logging Lie

The vote REJECT printf carried a literal backslash-n from an escaping-layer collision. The line printed with garbage; grep missed it. **The soundness held** (the pairing rejected the forged vote) but the logging lied by omission. Found by printf-density instrumentation.

> **CA-R199:** Every dispatched message prints its fate; printf-density is the instrument when a branch produces no output.

### DEF-432: The Parser That Could Be Killed By Its Own Input

The P15 external review's CRITICAL finding (an AI review; no human auditor), independently confirmed before the fix: the proof parser resized its transcript vectors from the UNTRUSTED `tnv` — a ~213-byte blob declaring `tnv = 2³²−1` demanded **~687 GB** and could OOM-kill the verifier. The transcript rounds are now DERIVED from the shape, the degree pinned, and the blob length an exact pure function of the dims — refused before a single byte is allocated. Pinned in a fuzz wall and survived by a live fleet node.

> **CA-R406:** Never let an untrusted length field size an allocation — a verifier that can be killed by its own parser has no soundness argument worth stating.

</details>

<details>
<summary><b>🔬 The Verification Table (34 golden-proven modules — click to expand)</b></summary>

| # | Layer | Component | Status | Receipt |
|:---:|---|---|:---:|---|
| 1 | Field | Pallas F_p (2,472 goldens) | ✅ | Bilingual parity |
| 2 | Field | Vesta F_q (516 goldens) | ✅ | Bilingual parity |
| 3 | Hash | Poseidon-3, Pallas domain | ✅ | MDS proven, 80 RCs |
| 4 | Hash | Poseidon-3, Vesta domain | ✅ | MDS proven, 80 RCs |
| 5 | Hash | Poseidon-3 as R1CS (1,088 constraints, measured) | ✅ | SAT + semantic bridge (step54) |
| 6 | BLS12-377 | F_r Montgomery CIOS kernel | ✅ | 64 DRBG pairs bit-exact |
| 7 | BLS12-377 | G1 Jacobian arithmetic | ✅ | 48 golden triples |
| 8 | BLS12-377 | Hash-to-G1 + Feldman DKG | ✅ | 34/34 share equations |
| 9 | BLS12-377 | Threshold BLS + beacon | ✅ | Real beacon chain |
| 10 | BLS12-377 | F_q2 + E' twist + G2 | ✅ | Generator-discovered |
| 11 | BLS12-377 | Pairing (Miller + Tate + BLS law) | ✅ | Secret-free verify |
| 12 | Zero-MEV | Order-bound decryption shares | ✅ | With 3 negatives |
| 13 | Zero-MEV | σ_user authorization + replay rejection | ✅ | Production hardened |
| 14 | Folding | Fold step family {F_head, F_exec, F_close} | ✅ | Golden-proven |
| 15 | Folding | CCS constraint layer + PC-matrix SAT | ✅ | All illegal edges unsat |
| 16 | Folding | 41-byte NIVC accumulator | ✅ | O(1) in entries |
| 17 | Folding | Epoch pipeline (M2 → fold) | ✅ | order_root feeds F_head |
| 18 | Transport | Beacon-seeded sampler + EMA scoring | ✅ | 2000-draw histogram |
| 19 | Proofs | Sum-check engine (dense MLEs) | ✅ | Chained-Poseidon FS |
| 20 | Proofs | Multilinear PCS | ✅ | Verifier-derivable points |
| 21 | Proofs | NIFS fold (compression) | ✅ | Exact |
| 22 | Light client | Epoch-header certificate | ✅ | One pairing per header |
| 23 | End-to-end | φ₀-φ₇ full epoch | ✅ | One binary, all seams |
| 24 | Vesta | F_q field twin | ✅ | 516 goldens |
| 25 | Vesta | Poseidon-3 Vesta domain | ✅ | DRBG over q_Vesta |
| 26–34 | Production | The Pasta cycle, folding, PoUW | ✅ | See DEC-232..281 |

</details>

---

## 🗂️ Documentation Index

| Document | What it is |
|---|---|
| [`docs/DECISIONS.md`](docs/DECISIONS.md) | The append-only decision ledger: 195 entries, 155 owned defects, 253 laws |
| [`docs/PROTOCOL_REVIEW_PACKET.md`](docs/PROTOCOL_REVIEW_PACKET.md) | The independent crypto/protocol reviewer's entry point (questions Q1–Q14 open) |
| [`docs/POUW_THREAT_MODEL.md`](docs/POUW_THREAT_MODEL.md) | Attack surfaces, the honest residuals, the fix evidence |
| [`docs/POUW_COMPARATIVE_ANALYSIS.md`](docs/POUW_COMPARATIVE_ANALYSIS.md) | Bittensor / Golem / Render / zkML positioned honestly — what is shared, what is distinctive, what is NOT novel |
| [`docs/ECONOMIC_USEFULNESS_DESIGN.md`](docs/ECONOMIC_USEFULNESS_DESIGN.md) | The staged usefulness rule (P1 models → P2 provenance → P3 demand) |
| [`examples/pouw_experiment/README.md`](examples/pouw_experiment/README.md) | The experiment receipts and what each proves — and does not |
| [Whitepaper PDF](https://github.com/sarinsk629-blip/hsma-core/releases/download/v4.0-whitepaper/Whitepaper_HSMA___Core_Ultimate.pdf) · [LaTeX](docs/whitepaper_v4.tex) | 1,681 lines. 15 theorems. 10 lemmas. 6 corollaries. 4 invariants. |

---

## 🗂️ Repository Structure

<details>
<summary><b>Click to expand the tree</b></summary>

```
hsma-core/
├── include/hsma/              # 72 implementation headers
│   ├── fe.hpp / fev.hpp       # Pallas / Vesta base fields
│   ├── pouw.hpp               # the PoUW verifier (v2 chain + v3 external)
│   ├── proofserde.hpp         # the external-proof wire law (DEF-432)
│   ├── usefulwork.hpp         # the settlement + content law
│   ├── usefuldemand.hpp       # the P1/P2 demand law (DEF-427)
│   ├── usefulchain.hpp        # the chain + shape + certified-op laws (DEF-428/429/431/433)
│   ├── explorer.hpp           # the node API surface + the law gates
│   ├── mfold.hpp / cfold.hpp  # HyperNova multifold + commitment folding
│   ├── whir.hpp / nivc.hpp    # WHIR-class opening + the 41-byte NIVC accumulator
│   ├── sumcheck.hpp / pcs.hpp / nifs.hpp   # the proof engine
│   ├── threshold/             # the BLS12-377 threshold module (DKG, pairing, beacon)
│   ├── econ/stake.hpp         # the stake + voice law
│   └── ...                    # fields, curves, hashing, SMT, mempool, consensus
├── generated/                 # the golden headers (tracked, determinism-proven)
├── conformance/               # the conformance programs (83 ctest-registered)
├── tools/
│   ├── epoch_node.cpp         # THE unified validator node
│   ├── claim_worker.cpp       # the independent worker (the CA-R405 split)
│   └── ...                    # probes, faucets, casts
├── scripts/
│   ├── gate.sh                # THE verification gate (clean-first + diag + 83 tests)
│   ├── gen/                   # the golden-vector emitters
│   └── check_no_fp.sh         # the float-free lint (DEC-090)
├── examples/pouw_experiment/  # the inference experiments + receipts/ (15, provenance-bound)
├── docs/                      # whitepaper, decisions, threat model, review packet
├── third_party/               # reference crates (ark, py_ecc, pairing)
└── .github/workflows/         # the CI gate
```

</details>

---

## 🤝 Contributing

We welcome contributors who appreciate verification discipline. The entry point:

1. Clone the repo
2. Run `./scripts/gate.sh` — observe **GATE GREEN**
3. Read [`docs/DECISIONS.md`](docs/DECISIONS.md) — understand the laws
4. Read [`docs/PROTOCOL_REVIEW_PACKET.md`](docs/PROTOCOL_REVIEW_PACKET.md) — the open questions (Q1–Q14) are the frontier
5. Pick an open question or propose one

All contributions require the same verification discipline: every change passes the gate, every defect is owned in the ledger.

---

## 📄 License

**In effect since 2027-01-02** (see [`LICENSE`](LICENSE)):

- **The HSMA node** — GNU Affero General Public License v3 (AGPL-3.0-only). Operators of a modified
  node offered as a network service must provide its users the corresponding source.
- **The proof and field library, the Python verifier, the experiments and the tools** — MIT
  ([`LICENSES/MIT.txt`](LICENSES/MIT.txt)), so they can be embedded without the AGPL applying.

Copyright in each contribution stays with its author, and the MIT grant of every contribution is
preserved; published MIT-only versions remain under MIT. The analysis behind the split is
[`docs/LICENSE_REVIEW.md`](docs/LICENSE_REVIEW.md) (an engineering review, not legal advice); the
HSMA name and logo are not covered by either licence.

---

<div align="center">

**Built by one person. The Satoshi path: build → publish → verify → wait.**

*195 register entries. 155 defects owned. 253 laws. π_E exists — 5,488 B, measured.*

# ***Zero hiding.***

</div>
