# The HSMA Two-Machine Verification Test — one operator submits, another independently verifies

Status: DESIGNED + scripted (this document). The audit's verdict was explicit:

> "The next major achievement should not be 100 claims on one machine. It should
> be one legitimate workload submitted by one operator and independently verified
> by another, with duplicate-credit attacks rejected. That would be a much
> stronger milestone for HSMA."

And the guardrail: "Do not claim fleet-level security until multiple independent
operators have completed the test under adversarial conditions." Nothing here
claims fleet security; this is the test that would EARN the first cross-operator
evidence.

## 1. Roles

| Role | Machine | Runs | Trust |
|---|---|---|---|
| Operator A (submitter) | machine 1 | one `epoch_node` (explorer on p2p+1000), `operator_a_submit.py` | none required of B |
| Operator B (verifier) | machine 2 (a DIFFERENT host; a second terminal on one host is only a rehearsal) | `operator_b_verify.py` (+ optionally its own peered node) | must NOT trust A's node self-verification, A's code, or A's evidence beyond its hashes |

## 2. The evidence contract

A exports `claim_evidence.json` — no secrets, no API keys (the writer scans and
refuses on a key pattern):

- `node` (A's explorer URL), `work_id`, `n` — where the claim lives;
- `input_commitment` — `ic = SHA256(le(A)||le(B))`, recomputed by A locally;
- `content_identity` — the DEF-426 canonical identity
  `SHA256("HSMA/POUW/WORK-CONTENT/v1" || le32(n) || ic)`, A's Python mirror of
  `include/hsma/usefulwork.hpp:92`;
- `claim_identity` — `SHA256(le64(id) || le64(n) || ic || result[:32))`, the
  exact fold-site derivation (`tools/epoch_node.cpp`) that the 0xC1
  claim-decree binds into the accumulator;
- `result_sha256` + `result_first32_hex` — so B detects a swapped/truncated
  result without A shipping the bytes;
- `node_self_verified` — A's node's own claim, carried ONLY as an honesty
  artifact. B's verdict never reads it as evidence.

## 3. B's fail-closed checks (`operator_b_verify.py`)

| Check | What B does | What it kills |
|---|---|---|
| B1 | fetches the preimage from A's `/claim_inputs/{id}` with B's OWN self-serve key (`GET /api_key` — B never holds A's secret) and hashes it to `ic` | a lying evidence file / tampered inputs |
| B2 | re-computes `C' = A x B` in PURE-PYTHON integer arithmetic mod the Pallas prime (no numpy, no HSMA code) and byte-compares against `/result` + the evidence result digest | a wrong/substituted result; the node's self-verification being trusted |
| B3 | re-derives `claim_id` and `content_identity` from the preimage and matches the evidence | an evidence/claim mismatch; a result prefix that does not bind |
| B4 | re-submits A's EXACT content bytes to A's node — must get `409 duplicate_work` with a content identity matching B's own mirror and `first_work_id == A's work_id` | duplicate-credit farming across operators (DEF-426 live) |
| B5 (optional) | if B runs its OWN peered node, B inspects its own `/verifier` + `/api` state and reports decree visibility HONESTLY | nothing — it is the fleet visibility report |

Verdict: `INDEPENDENTLY VERIFIED` requires B1-B4 ALL passing. B5 is reported,
never trusted (the claim-decree pool is per-node; cross-node aggregation is the
documented open gap — `POUW_THREAT_MODEL.md` section 5).

## 4. Exact procedure

Machine 1 (operator A):

```bash
git clone https://github.com/sarinsk629-blip/hsma-core.git && cd hsma-core
cmake -B build -G Ninja && cmake --build build --target epoch_node -j$(nproc)
mkdir -p ~/hsma-a && cd ~/hsma-a
HSMA_TESTNET_CPU_FOLD=1 /path/to/hsma-core/build/epoch_node 31233 2>&1 | tee node.log
#   explorer on :32233 — open this port to operator B (or use a tunnel)

cd /path/to/hsma-core/examples/pouw_experiment
python3 operator_a_submit.py --node http://<machine1-ip>:32233 \
    --evidence claim_evidence.json
#  -> ship claim_evidence.json to operator B (any channel; it carries no secret)
```

Machine 2 (operator B):

```bash
python3 operator_b_verify.py --evidence claim_evidence.json
#  with B's own peered node (optional):
HSMA_TESTNET_CPU_FOLD=1 ./build/epoch_node 31234 --seed <machine1-ip>:31233 &
python3 operator_b_verify.py --evidence claim_evidence.json \
    --own-node http://localhost:32234
```

Optionally B ALSO runs the public experiment script against A's node to observe
settlement/pool receipts from a second machine:

```bash
python3 hsma_settlement_experiment.py --node http://<machine1-ip>:32233 --node-log b_view.log
```

## 5. Pass criteria (what the pair of operators can HONESTLY claim afterwards)

1. A's claim is byte-exact verifiable from a machine A does not control, by an
   implementation (pure Python) independent of HSMA's C++ (B2).
2. The claim's identity binds exactly the preimage B fetched (B1, B3) — the
   accumulator-bound claim is the claim B verified.
3. Re-submitting the same content — from a DIFFERENT operator's account — earns
   nothing (B4, DEF-426): duplicate credit is not transferable across operators.
4. The evidence chain contains no secrets and no trusted self-verdicts.

What this does NOT yet prove (stated, not blurred): multi-operator CONSENSUS
security (B's node voting on A's epoch headers), cross-node settlement dedup,
adversarial network traffic, byzantine operator behavior. Those are the fleet
soak and the threat model's section 5 upgrade path.

## 6. Rehearsal-on-one-host note

Running both roles on one host exercises the same scripts and the same HTTP
surface but is NOT the two-machine result — it shares the network namespace and
the trust domain. Record which topology produced any receipt. A real two-host
run (two VPSes, B's key minted on B's machine, B's node peered to A's) is the
first entry in the audit's "independent operators" column.

Rehearsal v2 record (2026-12-23, commit ff04ae665d48, receipt
`examples/pouw_experiment/receipts/receipt_two_operator_rehearsal.json`): the
strongest rehearsal this host can produce, and STILL a rehearsal —

- two separate `epoch_node` processes, separate working directories, separate
  logs (`node_a.log`, `node_b.log`, `b_verify.log`);
- B minted its OWN self-serve API key on A's node (never A's secret);
- A's node reached at a DISTINCT network endpoint (127.0.0.2 — not merely
  localhost), so B's HTTP path crossed a network boundary;
- B ran its OWN node PEERED to A's (`--seed 127.0.0.2:31233`,
  "[peer] connected to seed") — the B5 fleet-visibility check ran live and
  reported honestly (per-node decree pool; cross-node aggregation is the open
  gap);
- B1, B2a/b/c, B3, B3b, B4, B4b, B4c, B5: ALL PASS — verdict
  INDEPENDENTLY VERIFIED, including the cross-operator duplicate resubmit
  rejected 409 with B's own content-identity mirror.

Still missing for the REAL two-machine entry: a second physical host, B's key
minted on that host, adversarial traffic between the hosts, and both logs
preserved from THAT topology. Do not upgrade this receipt's wording until
those exist.
