#!/usr/bin/env python3
"""
HSMA :: trivial_mutation_probe.py - the audit's Part B question, answered
EMPIRICALLY: "Test whether trivial input changes can manufacture rewards."

The Dec-2026 audit (ChatGPT, post-DEF-426 review) wrote:

    "DEF-426 prevents someone from submitting precisely the same matrices
     repeatedly. But it does not prove that every different matrix represents
     valuable AI work. For example, someone could submit ... Matrices with one
     element changed. ... Each has a different CID. Each might qualify for
     useful-work credit if it satisfies the current shape and verification
     rules. That means: Unique computation != Useful AI computation."

This probe runs EXACTLY that attack and reports the honest result:

  1 base workload (n=65, deterministic pseudo-random matrices) +
  9 mutations, each flipping exactly ONE 32-byte field element of field "b"
  (1 of 4,225 elements = 0.0237% of one operand) under fresh work ids.

  10 claims total = exactly one epoch fold at the default k=10 lifecycle, so
  every settlement is observable in the node log ("[useful] claim work_id N
  settled M MACs").

Expected honest outcome: the base claim AND all 9 mutations earn FULL credit
(n^3 = 274,625 MACs each). The content law is working as designed — each
mutation IS a different content identity — but the credit law cannot tell a
mutated-for-farming workload from a legitimate new inference. That gap is an
ECONOMICS problem (what the network promises to reward), not a SHA-256 or
dedup problem, and it is the input to docs/ECONOMIC_USEFULNESS_DESIGN.md.

The receipt records per-claim: how many elements changed, the old/new ic and
cid, whether the node accepted it, and the MACs the log says it earned.
No API key is ever written anywhere (the writer scans for key patterns).
Honest scope: ONE solo test node; this probe earns credit on that node by
design — that IS the finding.

Usage:
  python3 trivial_mutation_probe.py --node http://localhost:32233 \
      --node-log node.log --receipt receipt_trivial_mutation_probe.json
"""
import argparse
import hashlib
import json
import re
import subprocess
import time
import urllib.error
import urllib.request

# the Pallas F_p modulus (same constant the node enforces via DEC-105)
P = 0x40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001


def encode_fe(v: int) -> bytes:
    return (v % P).to_bytes(32, "little")


def le32(v: int) -> bytes:
    return v.to_bytes(4, "little")


def cid_of(n: int, ic_hex: str) -> str:
    """pure-Python mirror of include/hsma/usefulwork.hpp:92 (DEF-426)."""
    return hashlib.sha256(
        b"HSMA/POUW/WORK-CONTENT/v1" + le32(n) + bytes.fromhex(ic_hex)
    ).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", default="http://localhost:32233")
    ap.add_argument("--node-log", default="node.log")
    ap.add_argument("--n", type=int, default=65)
    ap.add_argument("--mutations", type=int, default=9,
                    help="single-element mutations; total claims = 1 + this "
                         "(10 = one full epoch fold at the default k=10)")
    ap.add_argument("--receipt",
                    default="receipt_trivial_mutation_probe.json")
    ap.add_argument("--repo", default=".", help="hsma-core repo dir for the commit hash")
    args = ap.parse_args()
    n = args.n
    total_claims = 1 + args.mutations

    print(f"== trivial-mutation probe: 1 base + {args.mutations} single-element "
          f"mutations, n={n} (one epoch fold at k={total_claims}) ==")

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

    node = Node(args.node)
    node.api_key()
    status = node.get("/api")
    epoch0 = status.get("epoch")
    print(f"   node epoch {epoch0} (key in memory only)")

    # deterministic base workload (same xorshift law as operator_a_submit.py;
    # content is reproducible from the seed — the CONTENT identity is what is
    # audited, not secrecy)
    st = (1337 * 2 + 1) & 0xFFFFFFFFFFFFFFFF
    def rnd():
        nonlocal st
        st ^= (st << 13) & 0xFFFFFFFFFFFFFFFF
        st ^= st >> 7
        st ^= (st << 17) & 0xFFFFFFFFFFFFFFFF
        return (st * 0x9E3779B97F4A7C15) % (1 << 64)
    a_vals = [rnd() % (1 << 254) for _ in range(n * n)]
    b_vals = [rnd() % (1 << 254) for _ in range(n * n)]
    a_hex = "".join(encode_fe(v).hex() for v in a_vals)
    b_base = bytes.fromhex("".join(encode_fe(v).hex() for v in b_vals))

    def submit_variant(b_bytes, label):
        """submit one (n, a, b) variant; returns dict with identities+status."""
        b_hex = b_bytes.hex()
        ic = hashlib.sha256(bytes.fromhex(a_hex) + b_bytes).hexdigest()
        cid = cid_of(n, ic)
        body = json.dumps({"n": n, "a": a_hex, "b": b_hex},
                          separators=(",", ":")).encode().decode()
        st_http, bdy = node.post_raw("/submit_gemm", body)
        try:
            resp = json.loads(bdy)
        except Exception:
            resp = {}
        wid = resp.get("work_id")
        rec = {"label": label, "http_status": st_http, "work_id": wid,
               "input_commitment": ic, "content_identity": cid,
               "accepted": st_http == 200 and wid is not None,
               "elements_changed": 0}
        return rec, b_hex

    claims = []
    t0 = time.time()
    base_rec, base_b_hex = submit_variant(b_base, "base")
    claims.append(base_rec)
    print(f"   base -> work_id {base_rec['work_id']} "
          f"ic {base_rec['input_commitment'][:16]}... cid {base_rec['content_identity'][:16]}...")
    time.sleep(6.5)  # the 10/min per-key rate limit, honestly respected

    # the 9 mutations: each flips EXACTLY ONE 32-byte field element of field b
    # (element index k*n + slot, value = base value XOR 1 mod p — the smallest
    # possible change that is still a canonical field element)
    for m in range(args.mutations):
        elem_idx = m * 7 % (n * n)          # deterministic distinct elements
        slot = elem_idx % 32
        mutated = bytearray(b_base)
        old = int.from_bytes(mutated[elem_idx * 32:elem_idx * 32 + 32], "little")
        new = (old ^ 1) % P
        mutated[elem_idx * 32:elem_idx * 32 + 32] = new.to_bytes(32, "little")
        rec, _ = submit_variant(bytes(mutated), f"mutation_{m + 1}")
        rec["elements_changed"] = 1
        rec["element_index"] = elem_idx
        claims.append(rec)
        print(f"   mutation {m + 1}: element {elem_idx}/{n * n} "
              f"(0.0237% of field b) -> work_id {rec['work_id']} "
              f"ic {rec['input_commitment'][:16]}... "
              f"accepted={rec['accepted']}")
        time.sleep(6.5)
    t_submit_total = time.time() - t0

    # sanity: the CONTENT law must still reject the base bytes verbatim
    st_dup, bdy_dup = node.post_raw("/submit_gemm",
                                    json.dumps({"n": n, "a": a_hex,
                                                "b": base_b_hex},
                                               separators=(",", ":")).encode().decode())
    try:
        dup_resp = json.loads(bdy_dup)
    except Exception:
        dup_resp = {}
    dup_rejected = st_dup == 409
    print(f"   base-bytes resubmit -> HTTP {st_dup} "
          f"({'the content law is ACTIVE' if dup_rejected else 'CONTENT LAW HOLE'})")

    # chase the epoch fold (claims settle at the epoch lifecycle, k=10)
    print("   waiting for the epoch fold + pool receipt (up to 120s)...")
    pool_receipt = None
    for _ in range(120):
        time.sleep(1.0)
        try:
            v = node.get("/verifier")
            if v.get("pool", {}).get("has") is True or v.get("has_receipt") is True:
                pool_receipt = v
                break
        except Exception:
            pass

    # parse the node log for the settlement lines (same law as the experiment)
    settles = {}
    try:
        with open(args.node_log, "r", errors="replace") as f:
            log_text = f.read()
        if re.search(r"hsma_[0-9a-f]{20,}", log_text):
            raise SystemExit("FATAL: API key in node log read path")
        for line in log_text.splitlines():
            if "[useful] claim work_id" in line:
                mm = re.search(r"work_id (\d+) settled (\d+) MACs", line)
                if mm:
                    settles[int(mm.group(1))] = int(mm.group(2))
            if "[verifier-pool]" in line and "duplicate-content" in line:
                mm = re.search(r"aggregate: (\d+) claims", line)
                if mm:
                    print(f"   pool aggregate: {mm.group(1)} claims")
    except FileNotFoundError:
        print(f"   WARN: node log {args.node_log} not found — settlement "
              f"attribution will be empty (honest zero)")

    for rec in claims:
        wid = rec.get("work_id")
        rec["macs_settled"] = settles.get(int(wid), 0) if wid is not None else 0

    full = n ** 3
    base_macs = claims[0]["macs_settled"]
    mut_macs = sum(r["macs_settled"] for r in claims[1:])
    accepted_muts = sum(1 for r in claims[1:] if r["accepted"])
    farming = (base_macs == full and accepted_muts == args.mutations
               and mut_macs == full * args.mutations)

    try:
        commit = subprocess.run(["git", "rev-parse", "--short=12", "HEAD"],
                                cwd=args.repo, capture_output=True, text=True,
                                timeout=10).stdout.strip()
    except Exception:
        commit = "unknown"

    pr = (pool_receipt or {}).get("pool", {})
    receipt = {
        "probe": "hsma_trivial_mutation_v1",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "node": args.node,
        "software_commit": commit,
        "question": "the Dec-2026 audit Part B: can trivial input changes "
                    "manufacture useful-work rewards? (unique computation vs "
                    "useful AI computation)",
        "law_refs": "cid = sha256('HSMA/POUW/WORK-CONTENT/v1'||le32(n)||ic) "
                    "(usefulwork.hpp:92, DEF-426); credit law n^3 MACs "
                    "(usefulwork.hpp:114-131 composed settle_claim)",
        "method": {
            "base": "deterministic pseudo-random 65x65 A/B (xorshift seed 1337, "
                    "canonical 32-byte LE Pallas F_p)",
            "mutation": "flip EXACTLY ONE 32-byte field element of field b per "
                        "claim (1 of 4225 elements = 0.0237% of one operand); "
                        "fresh work id each; 10 claims = one epoch fold at k=10",
        },
        "claims": claims,
        "duplicate_control": {"http_status": st_dup,
                              "rejected": dup_rejected,
                              "content_identity": dup_resp.get("content_identity"),
                              "verdict": "base bytes verbatim REJECTED 409 "
                              "(the DEF-426 law is active — the mutations above "
                              "are NOT duplicates; that is the finding)"
                              if dup_rejected else "NOT REJECTED (content-law hole)"},
        "pool_receipt": {"has": pr.get("has"), "size": pr.get("size"),
                         "tier1_ok": pr.get("tier1_ok"),
                         "content_dupes": pr.get("content_dupes"),
                         "pass": pr.get("pass")},
        "result": {
            "base_macs_settled": base_macs,
            "mutations_accepted": accepted_muts,
            "mutations_full_credit": sum(1 for r in claims[1:]
                                         if r["macs_settled"] == full),
            "mutation_macs_settled_total": mut_macs,
            "mutation_share_of_epoch_credit_pct": round(
                100.0 * mut_macs / max(1, mut_macs + base_macs), 4),
            "farming_confirmed": farming,
        },
        "verdict": (
            "FARMING CONFIRMED: 9 claims differing from the base by 0.0237% of "
            "one operand each earned full n^3 credit — unique computation != "
            "useful AI computation, empirically. The content law (DEF-426) is "
            "working exactly as designed; the gap is the ECONOMIC usefulness "
            "rule (what the network promises to reward), owned in "
            "docs/ECONOMIC_USEFULNESS_DESIGN.md — not a dedup or SHA-256 defect."
            if farming else
            "NOT REPRODUCED: see per-claim records above (either the credit law "
            "or the probe's expectations changed — investigate before claiming "
            "anything)."),
        "honesty": {
            "scope": "ONE solo test node; the credit earned here is testnet "
                     "weight, not money — the probe demonstrates the RULE, "
                     "not a realized payout",
            "node_verified_is": "node SELF-verification (NOT independent); the "
                                "settlement figures come from the node log's "
                                "own [useful] lines",
            "api_key": "REDACTED (policy: never stored or logged)",
        },
        "timing": {"submit_total_s": round(t_submit_total, 1)},
    }
    out = json.dumps(receipt, indent=1)
    if re.search(r"hsma_[0-9a-f]{20,}", out):
        raise SystemExit("FATAL: receipt contains an API-key pattern - refusing to write")
    with open(args.receipt, "w") as f:
        f.write(out)
    print(f"   receipt -> {args.receipt} ({len(out)} bytes, key-pattern scanned)")
    print("== verdict ==")
    print(f"   base: {base_macs}/{full} MACs | mutations: "
          f"{sum(1 for r in claims[1:] if r['macs_settled'] == full)}/"
          f"{args.mutations} at full credit ({mut_macs} MACs total, "
          f"{receipt['result']['mutation_share_of_epoch_credit_pct']}% of the "
          f"epoch's settled credit)")
    print(f"   {receipt['verdict']}")


if __name__ == "__main__":
    main()
