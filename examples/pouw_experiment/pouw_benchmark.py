#!/usr/bin/env python3
"""
HSMA :: pouw_benchmark.py - the FIRST MEASURED ECONOMICS of the PoUW claim path
(P12; the external review's economics table, MEASURED not estimated —
"proof generation also has a cost. We need to compare: worker execution time,
proof generation time, proof size, verification time... A fast verifier alone
does not establish an economically efficient system.")

Measured on a LIVE node (one solo host, HSMA_TESTNET_CPU_FOLD=1 — the testnet
CPU receipt band), per n in {65, 96, 128}, 3 claims each, open policy
(random GEMMs are admissible there — this measures the MACHINERY, not the
economics of demand):

  submit_encode_s     field-encoding both n x n operand matrices client-side
                      (the submitter's unavoidable packaging cost)
  wire_bytes          the POST body actually sent (both operands, hex)
  submit_rtt_s        the /submit_gemm round trip (server ingest + admission)
  verify_latency_s    submit -> DONE (the node's sum-check verification as
                      the caller experiences it, including queue/fold pacing)
  result_bytes        the /result payload size (the verified C matrix, hex)
  auditor_cpu_s       ONE pure-Python independent GEMM mod p per n (claim 0):
                      the independent auditor's recompute cost, single thread
  verifier_mac_rate   n^3 / verify_latency  (MACs cleared per second)
  auditor_mac_rate    n^3 / auditor_cpu_s

Plus, from the node log: the epoch fold wall-clocks and the settled-MAC total.

THE HONESTY LINE (the reviewer's own distinction, adopted verbatim): this is
EXACT FIELD ARITHMETIC (F_p) on CPU — NOT an FP16/FP32 GPU benchmark and it
must NOT be read as one. These numbers answer "what does VERIFICATION cost
relative to COMPUTE" — the verification economics — not "how fast is
inference vs a GPU cloud". The sum-check proof's wire size at claim scale is
not yet exposed on the API (the proof rides the fold; its transport
accounting lands with the P1-13 epoch-scale fold instantiation) — the
receipt says so instead of guessing.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hsma_inference_settlement_experiment import (
    P, Node, mat_to_hex, hex_to_mat, independent_gemm_modp, poll_result)

def le32(v):
    return v.to_bytes(4, "little")


def rnd_matrix(n, seed):
    """deterministic pseudo-random field matrix (xorshift64*), values < 2^254."""
    st = (seed * 2 + 1) & 0xFFFFFFFFFFFFFFFF

    def rnd():
        nonlocal st
        st ^= (st << 13) & 0xFFFFFFFFFFFFFFFF
        st ^= st >> 7
        st ^= (st << 17) & 0xFFFFFFFFFFFFFFFF
        return (st * 0x9E3779B97F4A7C15) % (1 << 256)
    return [[rnd() % (P - 1) for _ in range(n)] for _ in range(n)]


def mat_from_ints(M):
    return "".join(int(v).to_bytes(32, "little").hex() for row in M for v in row)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", default="http://localhost:32233")
    ap.add_argument("--node-log", default="node.log")
    ap.add_argument("--sizes", default="65,96,128")
    ap.add_argument("--per-size", type=int, default=3)
    ap.add_argument("--receipt", default="receipt_pouw_benchmark.json")
    ap.add_argument("--repo", default=".")
    args = ap.parse_args()
    sizes = [int(s) for s in args.sizes.split(",")]

    print("== [1/4] node handshake (open policy — the machinery, not the demand) ==")
    node = Node(args.node)
    node.api_key()
    st = node.get("/api")
    print(f"   network {st.get('network')} epoch {st.get('epoch')} "
          f"demand_policy={st.get('demand_policy')}")

    rows = []
    seed0 = 20261224
    for n in sizes:
        print(f"== [2/4] n={n} (n^3 = {n**3:,} MACs) — {args.per_size} claims ==")
        for c in range(args.per_size):
            A = rnd_matrix(n, seed0 + 1000 * n + 2 * c)
            B = rnd_matrix(n, seed0 + 1000 * n + 2 * c + 1)
            t0 = time.time()
            a_hex = mat_from_ints(A)
            b_hex = mat_from_ints(B)
            enc_s = time.time() - t0
            body = json.dumps({"n": n, "a": a_hex, "b": b_hex},
                              separators=(",", ":"))
            wire = len(body.encode())
            t0 = time.time()
            for _ in range(40):           # honest client behavior on 429: wait, retry
                try:
                    sub = node.post("/submit_gemm", body)
                    break
                except urllib.error.HTTPError as e:
                    if e.code != 429:
                        raise
                    time.sleep(30)
            rtt_s = time.time() - t0
            wid = sub.get("work_id")
            t0 = time.time()
            res, _ = poll_result(node, wid, timeout_s=1800)
            ver_s = time.time() - t0
            verified = res.get("verified") is True
            res_bytes = len(res.get("result", "")) // 2 if res.get("result") else 0
            aud_s = None
            if c == 0:  # ONE auditor recompute per size (single thread)
                t0 = time.time()
                cref = independent_gemm_modp(A, B, n)
                aud_s = time.time() - t0
                cnode = hex_to_mat(res["result"], n) if res.get("result") else None
                aud_match = all(cnode[i][j] == cref[i][j]
                                for i in range(n) for j in range(n)) if cnode else False
            else:
                aud_match = None
            row = {"n": n, "claim": c, "work_id": wid, "verified": verified,
                   "submit_encode_s": round(enc_s, 4), "wire_bytes": wire,
                   "submit_rtt_s": round(rtt_s, 4),
                   "verify_latency_s": round(ver_s, 3),
                   "result_matrix_bytes": res_bytes,
                   "auditor_cpu_s": round(aud_s, 2) if aud_s is not None else None,
                   "auditor_match_modp": aud_match,
                   "verifier_mac_rate": round(n ** 3 / ver_s) if ver_s > 0 else None,
                   "auditor_mac_rate": round(n ** 3 / aud_s) if aud_s else None}
            rows.append(row)
            print(f"   claim {c}: encode {enc_s:.3f}s wire {wire:,}B rtt {rtt_s:.3f}s "
                  f"verify {ver_s:.2f}s result {res_bytes:,}B "
                  f"auditor {row['auditor_cpu_s']}s match={aud_match} "
                  f"({'OK' if verified else 'FAILED'})")
            time.sleep(6.5)

    print("== [3/4] epoch folding + settle accounting from the node log ==")
    folds, settled_total = [], 0
    try:
        with open(args.node_log, "r", errors="replace") as f:
            log_text = f.read()
        if re.search(r"hsma_[0-9a-f]{20,}", log_text):
            raise SystemExit("FATAL: API key in node log read path")
        for line in log_text.splitlines():
            if "[useful] claim work_id" in line and "settled" in line:
                m = re.search(r"settled (\d+) MACs", line)
                if m:
                    settled_total += int(m.group(1))
            elif "[fold] epoch" in line and "COMPLETE" in line:
                folds.append(line.strip()[:120])
    except FileNotFoundError:
        print(f"   WARN: node log {args.node_log} not found")

    try:
        commit = subprocess.run(["git", "rev-parse", "--short=12", "HEAD"],
                                cwd=args.repo, capture_output=True, text=True,
                                timeout=10).stdout.strip()
    except Exception:
        commit = "unknown"

    print("== [4/4] receipt ==")
    by_n = {}
    for r in rows:
        by_n.setdefault(r["n"], []).append(r)
    summary = {}
    for n, rs in by_n.items():
        v = [r["verify_latency_s"] for r in rs if r["verified"]]
        summary[str(n)] = {
            "macs_per_claim": n ** 3,
            "claims": len(rs), "verified": sum(1 for r in rs if r["verified"]),
            "median_verify_latency_s": sorted(v)[len(v) // 2] if v else None,
            "median_verifier_mac_rate": sorted(x["verifier_mac_rate"] for x in rs if x["verifier_mac_rate"])[len(v) // 2] if v else None,
            "wire_bytes_median": sorted(x["wire_bytes"] for x in rs)[len(rs) // 2],
            "result_matrix_bytes": rs[0]["result_matrix_bytes"],
            "auditor_cpu_s": next((r["auditor_cpu_s"] for r in rs if r["auditor_cpu_s"] is not None), None),
            "auditor_mac_rate": next((r["auditor_mac_rate"] for r in rs if r["auditor_mac_rate"] is not None), None),
            "auditor_match_modp": next((r["auditor_match_modp"] for r in rs if r["auditor_match_modp"] is not None), None),
        }
    receipt = {
        "experiment": "hsma_p12_pouw_benchmark_v1",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "node": args.node, "software_commit": commit,
        "backend": "solo node, CPU receipt band (HSMA_TESTNET_CPU_FOLD=1), open policy",
        "honesty": {
            "arithmetic": "EXACT FIELD ARITHMETIC (F_p) on CPU — NOT an FP16/FP32 GPU "
                          "benchmark; the numbers answer what VERIFICATION costs relative "
                          "to COMPUTE, not inference speed vs a GPU cloud",
            "proof_wire_size": "the sum-check proof's transport size at claim scale is not "
                               "yet exposed on the API (the proof rides the epoch fold; its "
                               "accounting lands with the P1-13 fold instantiation) — not "
                               "guessed here",
            "verify_latency_includes": "queue + fold pacing at k=10 claims/epoch on one "
                                       "solo node; a fleet pipelines this",
        },
        "summary_by_n": summary,
        "per_claim": rows,
        "node_log": {"settled_macs_total_run": settled_total,
                     "fold_lines": folds[-6:]},
        "verdict": ("MEASURED: verification economics captured at three claim sizes — "
                    "every claim node-verified, the auditor's independent mod-p recompute "
                    "matches at every size, and the verifier's MAC rate vs the auditor's "
                    "single-thread rate is now a number, not a claim."
                    if all(r["verified"] for r in rows)
                    and all(next((r["auditor_match_modp"] for r in rs
                                  if r["auditor_match_modp"] is not None), False)
                            for rs in by_n.values())
                    else "VERDICT: FAIL/PARTIAL — unverified claims or auditor mismatch above"),
        "api_key": "REDACTED (policy: never stored or logged)",
    }
    out = json.dumps(receipt, indent=1)
    if re.search(r"hsma_[0-9a-f]{20,}", out):
        raise SystemExit("FATAL: receipt contains an API-key pattern — refusing to write")
    with open(args.receipt, "w") as f:
        f.write(out)
    print(f"   receipt -> {args.receipt} ({len(out)} bytes)")
    print(f"   {receipt['verdict']}")


if __name__ == "__main__":
    main()
