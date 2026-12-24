# HSMA PoUW — Comparative Analysis

**Status:** living document, P12. **Audience:** independent reviewers, protocol researchers, and anyone evaluating HSMA's PoUW pillar against the existing decentralized-AI-compute landscape.

**The one-line framing this document exists to enforce:** HSMA is not trying to be a faster GEMM, a cheaper GPU cloud, or a better AI marketplace. It is trying to answer one research question — *can a distributed network use independently verifiable computation as a measurable source of consensus participation, rather than relying only on capital or deliberately wasted work?* Everything below is written relative to that question.

---

## 1. Three separate engineering problems

GEMM (general matrix multiplication, C = A x B, M*K*N MACs) is established mathematics and the computational core of modern neural networks. But HSMA's architecture stacks three problems on top of it, and solving one does not solve the others:

| # | Problem | What it asks | HSMA status (P12) |
|---|---------|--------------|-------------------|
| 1 | **Make computation trustworthy** | A worker cannot fabricate a result or claim more work than it performed | Demonstrated: sum-check verification over the claim band, receipts re-verified element-wise by pure-Python auditors |
| 2 | **Make computation accountable** | The same computation cannot be rewarded twice, and its content is identified | Implemented: DEF-426 content identity (settles once, process-lifetime), DEF-427 registered-model + dataset-provenance law (strict policy) |
| 3 | **Make computation worth doing** | Someone needed or demanded this specific computation | **Open by design**: P3 (authenticated external demand) is design space; the guardrail (no token, no reward rule) holds until the demand law is built and adversarially tested |

Any comparison that blends these three problems is a category error. A network can be excellent at (1) and irrelevant at (3); a marketplace can be excellent at (3) with no cryptographic (1) at all.

## 2. Four questions a verified result does NOT collapse into one

| Question | What it establishes | Where HSMA stands |
|----------|--------------------|-------------------|
| Was a computation performed? | Work was executed | Yes — proven claims |
| Was the result mathematically correct? | Arithmetic verification succeeded | Yes — sum-check + independent mod-p mirror in every receipt |
| Was the work useful? | It solved a meaningful task | Partially — strict policy ties credit to a registered model + committed dataset; "useful" is still supply-side defined |
| Did someone need or pay for it? | There was actual demand | **No** — P3 is design space, honestly deferred |

The P10-followup probe made this concrete: nine single-element mutations of a real workload earned 90% of an epoch's credit under the open policy — *verified* did not mean *useful*. That measurement is why the demand law exists, and it is the honest baseline for every comparison below.

## 3. What HSMA's arithmetic is — and is not

**The arithmetic is exact field arithmetic (F_p), not floating point.** AI layers ride int8-quantized weights over integer inputs, so the field computation IS the model's true integer forward pass — every output element in a receipt is linked back to the model's integer pre-activations. This is deliberately NOT an FP16/FP32 GPU benchmark and must not be read as one when comparing against GPU clouds or inference providers. The benchmark receipt (`examples/pouw_experiment/receipt_pouw_benchmark.json`) measures the *verification economics* — what verify costs relative to compute — at claim sizes 65/96/128 on the CPU receipt band. It does not measure inference-throughput competitiveness, and no HSMA document should claim it does.

## 4. The landscape, positioned honestly

The descriptions below are deliberately high-level (public, well-known characterizations, not benchmark claims). Where a system's details are subnet-specific or application-specific, this document says so instead of guessing.

| System | What it actually is | Where it overlaps HSMA | The structural difference |
|--------|--------------------|------------------------|---------------------------|
| **Bittensor** | Miners provide AI services (inference, training, other digital commodities); validators score outputs under each subnet's incentive rules; the chain distributes incentives accordingly | Decentralized AI work; incentive design | Evaluation-based: quality is scored, not cryptographically proven per computation. HSMA's design goal is per-claim cryptographic verification whose settled weight feeds consensus voice — a different mechanism with different guarantees and different costs |
| **Golem** | A decentralized marketplace for compute resources (rendering, ML, data analysis, scientific computing) | Renting compute for real tasks | Marketplace: requestor-provider matching and payment, not per-computation proofs, and not consensus weight derived from the work itself |
| **Render Network** | Connects GPU providers with customers needing rendering and GPU workloads (incl. some generative-AI workflows) | GPU work for paying demand | Service delivery focus; the work's economic value comes from the customer relationship, not an on-chain proof of the arithmetic |
| **Flux** | Decentralized cloud infrastructure that can host AI workloads | Hosting compute | Infrastructure provisioning; verification of each model operation is not its defining mechanism |
| **zkML research** (layer-wise transformer proofs, lightweight LLM-execution verification, etc.) | Cryptographic proofs of neural-network inference | The verification problem itself | This is HSMA's actual peer category — and the one where HSMA must be compared honestly as a participant, not as a category inventor |

### What is NOT novel in HSMA (said plainly)

- GEMM is established mathematics.
- Sum-check protocols, Fiat–Shamir challenges, multilinear PCS, folding/NIVC accumulators, threshold cryptography, table-based non-arithmetic ops (softmax/LayerNorm rungs) — all exist in the literature and in other codebases.
- Verifiable AI inference is an active research field HSMA participates in, not one it invented.
- Decentralized compute marketplaces exist at scale.

### What is potentially distinctive (the integration, stated as a hypothesis to test — not as an achieved result)

1. Per-claim cryptographic verification (sum-check, no re-execution) whose settled output is *the consensus voice itself* — verification, settlement, and voice as ONE chain with ONE law each (DEF-422's settlement law; DEF-426's content law; DEF-427's demand law).
2. The demand law progression (registered model -> dataset provenance -> authenticated demand) as a *staged, measured* narrowing of what earns credit, with every 0-credit settlement naming its reason.
3. The Zero-MEV ordering pillar (commit-then-simulate) and recursive epoch folding as the surrounding infrastructure — separate pillars, out of scope of this document.

None of these is established as secure at fleet scale yet. The honest boundary list is in the README ("Known limitations at P12") and `docs/POUW_THREAT_MODEL.md`.

## 5. Two different markets

- **Market A — AI inference:** enormous established demand; companies buy it from cloud providers today. HSMA does not compete here, and should not claim to: cloud inference is faster and cheaper per request.
- **Market B — verifiable inference:** a narrower market with a genuine trust problem — *how does a customer know the provider ran the promised model on the promised input?* Potential customers: enterprises using external AI providers, model marketplaces, applications where model identity and computation provenance matter, organizations requiring auditable computation.

HSMA's economic thesis lives in Market B, extended by the consensus question. The honest commercial challenge (adopted from the external review): if HSMA's verification costs more than the trust problem is worth, nobody switches. That is why the measured economics receipt exists — the verifier-MAC-rate vs auditor-cost numbers are the beginning of an answer, not the end of one.

## 6. Capability table (what is demonstrated vs announced vs open)

| Capability | Status | Evidence |
|-----------|--------|----------|
| GEMM claim verification (sum-check, no re-execution) | Demonstrated | receipts 65/64/128-scale; benchmark receipt |
| External submission -> settlement -> consensus voice (one chain) | Demonstrated, solo node | DEF-422 + E+2 voice activation receipts |
| Duplicate-content resistance (once-only, content-addressed) | Implemented + live receipt | DEF-426, test_step74, 409 probes |
| Registered-model binding + dataset provenance (strict law) | Implemented + live receipt (FARMING CLOSED) | DEF-427, test_step75, `receipt_p12_demand_policy.json` |
| Complete two-layer model through the claim path | Implemented + live receipt | `receipt_complete_model.json` (P12) |
| Attention / softmax / LayerNorm as proven components | Components + conformance exist (`include/hsma/pouw/attention.hpp`, `softmax.hpp`, `layernorm.hpp`; steps 58-61); **not yet on the external claim path** | code + conformance |
| End-to-end transformer inference service | **Not established** | — |
| Node-enforced layer chaining | **Not established** (client-pinned in the P12 receipt; the protocol step is gated on independent review) | `docs/PROTOCOL_REVIEW_PACKET.md` |
| Cross-node dedup / restart-window closure (5.1-5.4) | **Open, deferred pending independent review** | threat model T3 |
| Two physical machines, independent operators | **Open** (strongest result: two-process two-operator rehearsal, one host) | `receipt_two_operator_rehearsal.json` |
| Authenticated external demand (P3) / token economics | **Open by design**; guardrail: no token until the demand law is built and adversarially tested | design doc |
| Production GPU fleet (10,000^3 class) | **Open** (scale, not design) | roadmap "Next" |

## 7. What would make the PoUW pillar genuinely competitive (the staged answer)

1. **Stage 1 — verifiable mathematical computation** (done, repeatedly measured): a worker cannot fabricate a result or overclaim.
2. **Stage 2 — registered AI computation** (implemented): arbitrary matrices no longer qualify under the strict law; the model's weights bytes are the identity.
3. **Stage 3 — dataset provenance** (implemented): inputs are bound to committed distinct-batch datasets; the one-element-mutation farming shape settles zero with the reason named.
4. **Stage 4 — more complete AI workloads** (in progress): the complete two-layer model rides the claim path; attention/softmax/LayerNorm components exist and their claim-path integration is the next engineering step; benchmark real tasks, not arithmetic size.
5. **Stage 5 — external demand** (design space): who asked for it, and what does a successful result mean. Registered models + dataset commitments alone do NOT prove useful work — a Sybil can register a meaningless model; the demand side is the real frontier.
6. **Stage 6 — distributed verification and settlement** (deferred, review-gated): independent nodes verify, prevent cross-node duplicate rewards, and agree on settlement — the 5.1-5.4 path in `docs/PROTOCOL_REVIEW_PACKET.md`.

And the standing caution, adopted from the external review and repeated here because it is the discipline that produced the P10->P11->P12 arc: **do not sacrifice correctness to chase bigger benchmark numbers.** A small computation that is genuinely useful, independently verifiable and economically demanded is a better foundation than a trillion-operation calculation nobody needs.

## 8. Sources and honesty notes

- The competitor characterizations above are high-level public descriptions, intentionally without benchmark or capability numbers — HSMA has not independently evaluated those systems, and this document must not fabricate comparisons it did not run.
- The "verified does not mean useful" framing, the two-market distinction, and the staged-evolution structure were sharpened by the external review dialogues (the Dec-2026 audit arc; the register entries DEF-422..427 and CA-R389..398 record the decisions with evidence).
- Every HSMA capability claim in section 6 links to a receipt or conformance program in this repository; claims without artifacts are listed as open, not blurred.
