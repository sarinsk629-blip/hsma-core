# Submitting a workload to HSMA PoUW (the simple version)

HSMA is a network where nodes prove their AI math is correct — so nobody has
to trust anybody. This page teaches the REAL submission flow as it exists
today (updated after the Dec-2026 external PoUW experiment; the previous
version of this file pointed at a demo host and an "ask us for a key" flow
that no longer matches the code).

## 0. What you need

- A running HSMA epoch node. The submission API lives INSIDE every node's
  explorer port (`p2p_port + 1000`; the docker-compose fleet maps node 1 to
  host port 32233). Run your own node locally — the old public demo host
  (3.237.91.235:32233) is NOT guaranteed to be up.
- `curl`. No signup, no approval: **API keys are self-serve** (the
  Bitcoin-address model — you generate your own key instantly).

## 1. Get your own API key (self-serve)

    curl http://localhost:32233/api_key

    {"api_key":"hsma_...48 hex...","note":"keep private; rate-limited 10/min;
     works on all nodes after next restart"}

Keep it private. It is rate-limited to 10 submissions/min. **Never paste it
into logs, receipts, screenshots, or bug reports.**

## 2. Submit a workload

    curl -X POST http://localhost:32233/submit_gemm \
      -H "Authorization: Bearer hsma_YOUR_KEY" \
      -d '{"n":64}'

Or bring your OWN data (`a`/`b` = n*n canonical 32-byte little-endian Pallas
field elements, hex; n*n*32 bytes each):

    curl -X POST http://localhost:32233/submit_gemm \
      -H "Authorization: Bearer hsma_YOUR_KEY" \
      -d '{"n":2,"a":"<2*2*32 bytes hex>","b":"<2*2*32 bytes hex>"}'

The response fields are EXACTLY:

    {"work_id":1,"status":"queued","n":2,"ingested":true,
     "tag_a":"...","tag_b":"...","tier":"fleet",
     "commitment":"<64 hex>","commitment_law":"sha256(le(A)||le(B))"}

- `tier` — `"fleet"` (n<=64) or `"anchor-only (verify cost 9.8s at 256)"`
  (64<n<=256).
- `commitment` — SHA256 of the submitted bytes le(A)||le(B), the same value
  the claim preimage binds. (Fixed in DEF-424: an earlier build carried the
  tier label in this field and the commitment in a `verification` field —
  that swap is dead; `conformance/test_step73_api_contract.cpp` pins it.)
- `backend` — present only when the mint came through the CPU-fold band.

## 3. Poll the result

    curl http://localhost:32233/result/1

    {"work_id":1,"status":"DONE","verified":true,"result":"<n*n*32 bytes hex>"}

`status` is `DONE` only with `verified:true`; the `result` is C serialized as
n*n canonical 32-byte little-endian field elements.

## 4. Verify it yourself (the honest part)

    curl -H "Authorization: Bearer hsma_YOUR_KEY" \
      http://localhost:32233/claim_inputs/1

    {"work_id":1,"n":2,"a":"<hex>","b":"<hex>","c":"<hex>"}

Recompute A×B yourself in EXACT field arithmetic — integer arithmetic mod the
Pallas prime p = 0x40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001
— and compare element-by-element. **Never substitute floating-point
comparison for the field check.** Working code: `tools/decode_result.py` and
`examples/pouw_experiment/` (three receipts from the first external
experiment run).

## The bands (honest costs)

- `n <= 64` — fleet-verifiable: every node can re-check the claim (~0.6 s at
  64) inside the epoch cadence.
- `64 < n <= 256` — needs a GPU backend, or `HSMA_TESTNET_CPU_FOLD=1` on a
  CPU testnet node (the measured testnet receipt band; responses carry the
  honest `backend` label).
- **Claims settle only for `64 < n <= 256`** (`include/hsma/usefulwork.hpp`,
  CLAIM_N_MIN/CLAIM_N_MAX): fleet-band work is verified and proven but does
  not produce a settling claim.
- `n > 256` — rejected with 400 (`DEF-423`: out-of-range n is a hard
  rejection; commit-then-deliver is not implemented).

## Honest boundaries

- The node verifying your workload is **node-side self-verification**.
  *Independent* verification means downloading the preimage via
  `/claim_inputs` and recomputing — anyone can do it, and the rotating
  epoch-verifier re-derives one claim per epoch plus a pool aggregate
  (public receipt: `GET /verifier`).
- `POST /register_model` registers dev-derived placeholder bytes today.
  Real weight upload is not implemented yet — do not cite it as a genuine
  model registration.
- Consensus-weight activation of settled work lags to epoch E+2 and is
  gated by epoch-digest agreement (`include/hsma/usefulwork.hpp`).

## Run your own node

    docker-compose up          # the 4-node testnet fleet; node 1 explorer on 32233
    # or from source:
    cmake -B build -G Ninja && cmake --build build --target epoch_node
    ./build/tools/epoch_node --help

Experiment receipts from the first external run (synthetic 64x64, real
model-derived 64x64, settling 65x65): `examples/pouw_experiment/`.
( technical deep-dive: docs/whitepaper_v4.pdf )
