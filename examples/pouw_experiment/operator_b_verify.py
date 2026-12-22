#!/usr/bin/env python3
"""
HSMA :: operator_b_verify.py - OPERATOR B (the independent verifier) of the
two-machine verification test (docs/TWO_MACHINE_TEST.md).

Given ONLY operator A's evidence file, B verifies the claim WITHOUT trusting
A's node self-verification:

  [B1] byte-exact PREIMAGE: fetch a/b from A's node /claim_inputs (self-serve
       key on A's node — B never holds A's key) and check they hash to the
       evidence's input commitment ic;
  [B2] INDEPENDENT RECOMPUTE: C' = A x B in PURE-PYTHON integer arithmetic
       mod the Pallas prime (no numpy, no HSMA code) and byte-compare against
       /result — the verifier-held-arrays independence class;
  [B3] CLAIM IDENTITY: re-derive claim_id = SHA256(le64(id)||le64(n)||ic||
       result[:32)) and match the evidence — the identity that the claim-decree
       fold binds into the accumulator;
  [B4] DUPLICATE CANNOT DOUBLE-EARN (DEF-426): B re-submits the SAME content
       bytes to A's node — it MUST be rejected 409 with a content identity
       matching B's own Python mirror of usefulwork.hpp:92;
  [B5] (optional, --own-node) FLEET VISIBILITY: if B runs its OWN node peered
       with A's, B checks its own node for the claim's decree visibility and
       states honestly what is and is not yet observable cross-node (the
       claim-decree pool is per-node — the documented gap in
       docs/POUW_THREAT_MODEL.md §5).

Every check is FAIL-CLOSED: the printed verdict requires ALL of B1..B4 (B5
reports honestly but cannot fail the solo verdict — it is the fleet upgrade
path, not a solo fact).

Usage:
  python3 operator_b_verify.py --evidence claim_evidence.json \
      [--own-node http://localhost:32234]
"""
import argparse
import hashlib
import json
import time
import urllib.request
import urllib.error

P = 0x40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001


def le64(v: int) -> bytes:
    return v.to_bytes(8, "little")


def le32(v: int) -> bytes:
    return v.to_bytes(4, "little")


def decode_fe(b: bytes) -> int:
    v = int.from_bytes(b, "little")
    if v >= P:
        raise ValueError("non-canonical element from node (DEC-105 violation)")
    return v


def gemm_modp(a_bytes, b_bytes, n):
    """PURE-PYTHON integer GEMM C = A x B mod p — the independent implementation."""
    A = [[decode_fe(a_bytes[(i * n + k) * 32:(i * n + k) * 32 + 32]) for k in range(n)]
         for i in range(n)]
    B = [[decode_fe(b_bytes[(k * n + j) * 32:(k * n + j) * 32 + 32]) for j in range(n)]
         for k in range(n)]
    C = [[0] * n for _ in range(n)]
    for i in range(n):
        Ai = A[i]
        Ci = C[i]
        for k in range(n):
            a = Ai[k]
            if a == 0:
                continue
            Bk = B[k]
            for j in range(n):
                Ci[j] = (Ci[j] + a * Bk[j]) % P
    return C


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--own-node", default=None,
                    help="operator B's OWN node (peered with A's) for the fleet "
                         "visibility check [B5]; optional")
    args = ap.parse_args()

    ev = json.load(open(args.evidence))
    if ev.get("role") != "operator A (submitter)":
        raise SystemExit("not an operator-A evidence file")
    node_url = ev["node"].rstrip("/")
    wid, n = ev["work_id"], ev["n"]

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
        def post_raw(self, path, body, timeout=60):
            req = urllib.request.Request(self.base + path, data=body.encode(),
                                         method="POST")
            req.add_header("Authorization", "Bearer " + self.key)
            req.add_header("Content-Type", "application/json")
            try:
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    return r.status, r.read().decode()
            except urllib.error.HTTPError as e:
                return e.code, e.read().decode()
        def api_key(self):
            self.key = self.get("/api_key")["api_key"]

    fails = 0
    def CHECK(cond, msg):
        nonlocal fails
        print(f"   [{'PASS' if cond else 'FAIL'}] {msg}")
        if not cond:
            fails += 1

    print(f"== operator B: independent verification of work {wid} (n={n}) ==")
    print(f"   evidence: {args.evidence} | A's node: {node_url}")

    a = Node(node_url)
    a.api_key()   # B's OWN self-serve key on A's node — never A's secret

    # [B1] the preimage, byte-exact against the evidence commitment
    pre = a.get(f"/claim_inputs/{wid}")
    a_hex, b_hex = pre.get("a", ""), pre.get("b", "")
    ic_check = hashlib.sha256(bytes.fromhex(a_hex) + bytes.fromhex(b_hex)).hexdigest()
    CHECK(ic_check == ev["input_commitment"],
          "B1 preimage hashes to the evidence input commitment (byte-exact)")

    # [B2] the independent recompute, byte-exact against /result
    res = a.get(f"/result/{wid}")
    CHECK(res.get("status") == "DONE" and res.get("verified") is True,
          "B2a A's node reports the claim DONE (informational, NOT trusted)")
    result_raw = bytes.fromhex(res["result"])
    CHECK(hashlib.sha256(result_raw).hexdigest() == ev["result_sha256"],
          "B2b the served result matches the evidence result digest")
    C = gemm_modp(bytes.fromhex(a_hex), bytes.fromhex(b_hex), n)
    out = bytearray()
    for row in C:
        for v in row:
            out += v.to_bytes(32, "little")
    CHECK(bytes(out) == result_raw,
          "B2c PURE-PYTHON mod-p recompute of A x B == the served result "
          "(byte-exact, verifier-held arrays)")

    # [B3] the claim identity re-derivation
    cid_b = hashlib.sha256(
        b"HSMA/POUW/WORK-CONTENT/v1" + le32(n) + bytes.fromhex(ev["input_commitment"])
    ).hexdigest()
    claim_id_b = hashlib.sha256(
        le64(wid) + le64(n) + bytes.fromhex(ev["input_commitment"])
        + result_raw[:32]).hexdigest()
    CHECK(claim_id_b == ev["claim_identity"],
          "B3 claim identity re-derived from the preimage matches the evidence "
          "(the digest the 0xC1 claim-decree binds)")
    CHECK(cid_b == ev["content_identity"],
          "B3b DEF-426 content identity re-derived matches the evidence")

    # [B4] the duplicate cannot double-earn — B re-submits the SAME bytes
    body = json.dumps({"n": n, "a": a_hex, "b": b_hex},
                      separators=(",", ":")).encode().decode()
    st, bdy = a.post_raw("/submit_gemm", body)
    try:
        resp = json.loads(bdy)
    except Exception:
        resp = {}
    CHECK(st == 409 and "duplicate" in str(resp.get("error", "")),
          f"B4 re-submitting A's exact content is REJECTED (HTTP {st}, DEF-426)")
    CHECK(resp.get("content_identity") == cid_b,
          "B4b the 409's content identity matches B's own Python mirror")
    CHECK(str(resp.get("first_work_id")) == str(wid),
          "B4c the 409 names A's work as the FIRST (only) credit holder")

    # [B5] fleet visibility via B's OWN node (optional, honest-by-construction)
    if args.own_node:
        print("== [B5] fleet visibility via operator B's OWN node ==")
        try:
            b = Node(args.own_node)
            b.api_key()
            bver = b.get("/verifier")
            dec = b.get("/api")   # decree count / epoch state of B's own node
            print(f"   B's node: epoch {dec.get('epoch')} decrees {dec.get('decree_count')} "
                  f"| pi_E {dec.get('pi_e_status')} | own pool receipt: "
                  f"has={bver.get('pool', {}).get('has')} size={bver.get('pool', {}).get('size')}")
            print("   HONEST STATE: the claim-decree pool is per-node; B's node sees "
                  "A's decrees only if they gossiped BEFORE B's epoch pool snapshot "
                  "and B aggregates them — cross-node claim aggregation is the "
                  "documented open gap (docs/POUW_THREAT_MODEL.md section 5). "
                  "B's verdict above does NOT depend on it.")
        except Exception as e:
            print(f"   [INFO] own-node check failed ({e}) — reported, not fatal: "
                  "B5 is the fleet upgrade path, not a solo fact")

    print("== verdict ==")
    if fails == 0:
        print("VERDICT: INDEPENDENTLY VERIFIED — one legitimate workload, submitted by "
              "operator A, verified byte-exact by operator B with ZERO trust in A's "
              "self-verification, and the duplicate resubmit REJECTED by the content law.")
    else:
        print(f"VERDICT: {fails} CHECK(S) FAILED — the claim is NOT independently verified")
    raise SystemExit(0 if fails == 0 else 1)


if __name__ == "__main__":
    main()
