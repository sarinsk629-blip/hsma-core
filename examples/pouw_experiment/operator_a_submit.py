#!/usr/bin/env python3
"""
HSMA :: operator_a_submit.py - OPERATOR A (the work submitter) of the
two-machine independent-verification test (docs/TWO_MACHINE_TEST.md).

One operator submits ONE genuine claim at the settlement band and exports an
evidence file that gives a SECOND operator everything needed to verify the
claim INDEPENDENTLY — without trusting this node's self-verification and
without receiving any secret:

  - the claim's location (node URL, work_id, n)
  - the input commitment ic = SHA256(le(A)||le(B)) (recomputed locally)
  - the canonical content identity cid (DEF-426, recomputed locally —
    the pure-Python mirror of include/hsma/usefulwork.hpp:92)
  - the claim identity claim_id = SHA256(le64(id)||le64(n)||ic||result[:32))
    (the exact fold-site derivation, tools/epoch_node.cpp) — this is the
    32-byte digest operator B re-derives and looks for in the decree history
  - the result digest (so B can detect a swapped result without holding it)

The API key is fetched self-serve (GET /api_key), kept in memory only, and
NEVER written to the evidence file (the writer scans for key patterns and
refuses). Honest scope: A's "verified" is the node's SELF-verification; the
whole point of the test is that B does not need to trust it.

Usage:
  python3 operator_a_submit.py --node http://localhost:32233 \
      --evidence claim_evidence.json [--n 65] [--seed 42]
"""
import argparse
import hashlib
import json
import time

# the Pallas F_p modulus (same constant the node enforces via DEC-105)
P = 0x40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001


def encode_fe(v: int) -> bytes:
    return (v % P).to_bytes(32, "little")


def le64(v: int) -> bytes:
    return v.to_bytes(8, "little")


def le32(v: int) -> bytes:
    return v.to_bytes(4, "little")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", default="http://localhost:32233")
    ap.add_argument("--evidence", default="claim_evidence.json")
    ap.add_argument("--n", type=int, default=65, help="settlement band: 65..256")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    import urllib.request
    import urllib.error

    class Node:
        def __init__(self, base):
            self.base = base.rstrip("/")
            self.key = None
        def get(self, path, timeout=30):
            req = urllib.request.Request(self.base + path)
            if self.key:
                req.add_header("Authorization", "Bearer " + self.key)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode())
        def post(self, path, body, timeout=60):
            req = urllib.request.Request(self.base + path, data=body.encode(),
                                         method="POST")
            req.add_header("Authorization", "Bearer " + self.key)
            req.add_header("Content-Type", "application/json")
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode())
        def api_key(self):
            self.key = self.get("/api_key")["api_key"]

    n = args.n
    if not (65 <= n <= 256):
        raise SystemExit("claim band is 65..256 (usefulwork.hpp CLAIM_N_MIN/MAX)")

    print(f"== operator A: one genuine claim, n={n}, on {args.node} ==")
    node = Node(args.node)
    node.api_key()
    print("   self-serve key acquired (memory only)")

    # a deterministic pseudo-random workload — A's own data, reproducible from
    # the recorded seed (the CONTENT identity is what matters, not secrecy)
    st = (args.seed * 2 + 1) & 0xFFFFFFFFFFFFFFFF
    def rnd():
        nonlocal st
        st ^= (st << 13) & 0xFFFFFFFFFFFFFFFF
        st ^= st >> 7
        st ^= (st << 17) & 0xFFFFFFFFFFFFFFFF
        return (st * 0x9E3779B97F4A7C15) % (1 << 64)
    a_vals = [rnd() % (1 << 254) for _ in range(n * n)]
    b_vals = [rnd() % (1 << 254) for _ in range(n * n)]
    a_hex = "".join(encode_fe(v).hex() for v in a_vals)
    b_hex = "".join(encode_fe(v).hex() for v in b_vals)
    ic = hashlib.sha256(bytes.fromhex(a_hex) + bytes.fromhex(b_hex)).hexdigest()
    cid = hashlib.sha256(b"HSMA/POUW/WORK-CONTENT/v1" + le32(n)
                         + bytes.fromhex(ic)).hexdigest()
    print(f"   ic  = {ic[:32]}...")
    print(f"   cid = {cid[:32]}...  (DEF-426 content identity, Python mirror)")

    body = json.dumps({"n": n, "a": a_hex, "b": b_hex},
                      separators=(",", ":")).encode().decode()
    sub = node.post("/submit_gemm", body)
    wid = sub["work_id"]
    print(f"   submitted -> work_id {wid} "
          f"(commitment matches: {sub.get('commitment') == ic})")

    t0 = time.time()
    res = None
    while time.time() - t0 < 600:
        r = node.get(f"/result/{wid}")
        if r.get("status") in ("DONE", "FAILED"):
            res = r
            break
        time.sleep(0.7)
    if res is None or res.get("status") != "DONE" or res.get("verified") is not True:
        raise SystemExit("claim did not complete verified — nothing to export")

    # the exact fold-site claim identity (tools/epoch_node.cpp):
    # claim_id = SHA256(le64(id) || le64(n) || ic || result_first32)
    result_raw = bytes.fromhex(res["result"])
    claim_id = hashlib.sha256(le64(wid) + le64(n) + bytes.fromhex(ic)
                              + result_raw[:32]).hexdigest()

    evidence = {
        "role": "operator A (submitter)",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "node": args.node,
        "work_id": wid,
        "n": n,
        "input_commitment": ic,
        "content_identity": cid,
        "claim_identity": claim_id,
        "result_sha256": hashlib.sha256(result_raw).hexdigest(),
        "result_first32_hex": result_raw[:32].hex(),
        "node_self_verified": res.get("verified"),
        "honesty": "node_self_verified is the node's SELF-check of its own proof; "
                   "operator B must NOT trust it — B re-derives everything from "
                   "/claim_inputs and pure-python field arithmetic",
        "law_refs": "ic = sha256(le(A)||le(B)) (explorer.hpp ingestion); "
                    "cid = sha256('HSMA/POUW/WORK-CONTENT/v1'||le32(n)||ic) "
                    "(usefulwork.hpp:92); claim_id = sha256(le64(id)||le64(n)||"
                    "ic||result[:32)) (tools/epoch_node.cpp fold site)",
    }
    out = json.dumps(evidence, indent=1)
    import re as _re
    if _re.search(r"hsma_[0-9a-f]{20,}", out):
        raise SystemExit("FATAL: evidence file contains an API-key pattern")
    with open(args.evidence, "w") as f:
        f.write(out)
    print(f"   evidence -> {args.evidence} (key-pattern scanned)")
    print(f"   claim_identity = {claim_id[:32]}...")
    print("   NOW hand the evidence file to operator B (any channel) and run:")
    print(f"     python3 operator_b_verify.py --evidence {args.evidence} "
          f"[--own-node http://localhost:32234]")


if __name__ == "__main__":
    main()
