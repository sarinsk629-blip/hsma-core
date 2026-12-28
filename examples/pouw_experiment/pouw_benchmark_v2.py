#!/usr/bin/env python3
"""
HSMA :: pouw_benchmark_v2.py - the proof economics MEASURED SEPARATELY (P13;
the external review's P13 directive: "Measure proof-generation cost, proof
transport size and verification cost separately" — CA-R403).

The v1 benchmark (P12) measured the END-TO-END verify latency (submit->DONE,
including queue/fold pacing) and the independent auditor's recompute. THIS
benchmark adds the node's INTERNAL breakdown, exposed by the DEF-428/429
node at /verifier (proof_metrics, written at the worker site):

  gemm_ms      the verifier's OWN recomputation of the claimed GEMM (the
               F_p arithmetic the settlement is about)
  prove_ms     the sum-check proof GENERATION (prove_gemm_v2)
  verify_ms    the proof VERIFICATION pass (verify_gemm_v2, crypto only)
  proof_struct_bytes / proof_rounds   the proof's structural size

THE HONESTY LINE (extended, CA-R400/CA-R403): still EXACT FIELD ARITHMETIC
(F_p) on CPU — NOT an FP16/FP32 GPU benchmark. The claim proof's WIRE
serialization still rides the epoch fold (P1-13): the STRUCTURAL size is
measured here; the transport accounting is stated as not-yet-exposed, not
guessed. What the new numbers answer: is the PROOF WORK (prove+verify) or
the GEMM RECOMPUTE the dominant verification cost at each size?

Gates (FAIL-CLOSED):
  G1 every claim node-verified at every size
  G2 the auditor's independent mod-p recompute matches the node's verified C
     at every size
  G3 the /verifier proof_metrics block exists and is bound to THIS claim
     (work_id matches) at every claim
  G4 the internal breakdown is internally consistent: gemm+prove+verify is a
     non-empty decomposition (each component > 0)
"""
import argparse
import json
import re
import subprocess
import sys
import time
import urllib.error

import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hsma_inference_settlement_experiment import (
    Node, hex_to_mat, independent_gemm_modp, poll_result)
from pouw_benchmark import rnd_matrix, mat_from_ints
import provenance  # CA-R404: the receipt provenance law


def median(v):
    v = sorted(x for x in v if x is not None)
    return v[len(v) // 2] if v else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", default="http://localhost:32233")
    ap.add_argument("--node-log", default="node.log")
    ap.add_argument("--sizes", default="65,96,128")
    ap.add_argument("--per-size", type=int, default=3)
    ap.add_argument("--receipt", default="receipt_pouw_benchmark_v2.json")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--node-bin", default="",
                    help="path to the epoch_node binary (recorded in the receipt's provenance block)")
    ap.add_argument("--node-cmd", default="",
                    help="the node boot command (recorded verbatim in the provenance block)")
    ap.add_argument("--build-type", default="MinSizeRel",
                    help="the CMAKE_BUILD_TYPE the node binary was built with")
    args = ap.parse_args()
    sizes = [int(s) for s in args.sizes.split(",")]

    print("== [1/4] node handshake (open policy — the machinery, not the demand) ==")
    node = Node(args.node)
    node.api_key()
    st = node.get("/api")
    print(f"   network {st.get('network')} epoch {st.get('epoch')} "
          f"demand_policy={st.get('demand_policy')} shape_law={st.get('shape_law')}")

    rows = []
    seed0 = 20261228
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
            for _ in range(40):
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
            # THE P13 ADDITION: the node's INTERNAL proof economics, read
            # from /verifier (the worker writes them at settlement)
            v = node.get("/verifier")
            pm = v.get("proof_metrics", {})
            pm_bound = (pm.get("work_id") == wid)
            gemm_ms, prove_ms, verify_ms = pm.get("gemm_ms"), pm.get("prove_ms"), pm.get("verify_ms")
            pbytes, prounds = pm.get("proof_struct_bytes"), pm.get("proof_rounds")
            decomp_ok = all(isinstance(x, (int, float)) and x > 0
                            for x in (gemm_ms, prove_ms, verify_ms))
            aud_s, aud_match = None, None
            if c == 0:
                t0 = time.time()
                cref = independent_gemm_modp(A, B, n)
                aud_s = time.time() - t0
                cnode = hex_to_mat(res["result"], n) if res.get("result") else None
                aud_match = all(cnode[i][j] == cref[i][j]
                                for i in range(n) for j in range(n)) if cnode else False
            row = {"n": n, "claim": c, "work_id": wid, "verified": verified,
                   "submit_encode_s": round(enc_s, 4), "wire_bytes": wire,
                   "submit_rtt_s": round(rtt_s, 4),
                   "verify_latency_s": round(ver_s, 3),
                   "result_matrix_bytes": res_bytes,
                   "proof": {"bound_to_claim": pm_bound,
                             "gemm_recompute_ms": gemm_ms,
                             "prove_ms": prove_ms,
                             "verify_ms": verify_ms,
                             "proof_struct_bytes": pbytes,
                             "proof_rounds": prounds,
                             "decomposition_ok": decomp_ok,
                             "proof_work_total_ms": (round(gemm_ms + prove_ms + verify_ms, 3)
                                                     if decomp_ok else None)},
                   "auditor_cpu_s": round(aud_s, 2) if aud_s is not None else None,
                   "auditor_match_modp": aud_match,
                   "verifier_mac_rate": round(n ** 3 / ver_s) if ver_s > 0 else None,
                   "auditor_mac_rate": round(n ** 3 / aud_s) if aud_s else None}
            rows.append(row)
            print(f"   claim {c}: verify {ver_s:.2f}s | gemm {gemm_ms}ms "
                  f"prove {prove_ms}ms crypto-verify {verify_ms}ms | "
                  f"proof {pbytes}B ({prounds} rounds) | bound={pm_bound} "
                  f"auditor={row['auditor_cpu_s']} match={aud_match} "
                  f"({'OK' if verified else 'FAILED'})")
            time.sleep(6.5)

    print("== [3/4] settle accounting from the node log ==")
    settled_total = 0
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
    except FileNotFoundError:
        print("   WARN: node log not found")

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
            "median_verify_latency_s": median(v),
            "median_verifier_mac_rate": median([x["verifier_mac_rate"] for x in rs]),
            "wire_bytes_median": median([x["wire_bytes"] for x in rs]),
            "result_matrix_bytes": rs[0]["result_matrix_bytes"],
            "auditor_cpu_s": next((r["auditor_cpu_s"] for r in rs if r["auditor_cpu_s"] is not None), None),
            "auditor_mac_rate": next((r["auditor_mac_rate"] for r in rs if r["auditor_mac_rate"] is not None), None),
            "auditor_match_modp": next((r["auditor_match_modp"] for r in rs if r["auditor_match_modp"] is not None), None),
            # THE P13 SEPARATION (medians over verified claims)
            "proof_economics": {
                "gemm_recompute_ms_median": median([r["proof"]["gemm_recompute_ms"] for r in rs]),
                "prove_ms_median": median([r["proof"]["prove_ms"] for r in rs]),
                "verify_crypto_ms_median": median([r["proof"]["verify_ms"] for r in rs]),
                "proof_struct_bytes": rs[0]["proof"]["proof_struct_bytes"],
                "proof_rounds": rs[0]["proof"]["proof_rounds"],
                "dominant_cost": ("gemm_recompute" if (median([r["proof"]["gemm_recompute_ms"] for r in rs]) or 0)
                                  >= max(median([r["proof"]["prove_ms"] for r in rs]) or 0,
                                         median([r["proof"]["verify_ms"] for r in rs]) or 0)
                                  else "proof_generation"),
            },
        }
    g1 = all(r["verified"] for r in rows)
    g2 = all(next((r["auditor_match_modp"] for r in rs if r["auditor_match_modp"] is not None), False)
             for rs in by_n.values())
    g3 = all(r["proof"]["bound_to_claim"] and r["proof"]["proof_struct_bytes"] for r in rows)
    g4 = all(r["proof"]["decomposition_ok"] for r in rows)
    gates = [("G1 every claim node-verified", g1),
             ("G2 auditor recompute matches at every size", g2),
             ("G3 proof_metrics bound to each claim (work_id match)", g3),
             ("G4 the internal decomposition is non-empty (each component > 0)", g4)]
    ok = all(v for _, v in gates)
    # CA-R404 (P14): bind the receipt to the EXACT source that produced it
    prov = provenance.collect(repo=args.repo, node_bin=args.node_bin,
                              build_type=args.build_type, node_cmd=args.node_cmd,
                              experiment_cmd=" ".join(sys.argv))
    provenance.guard(prov)
    receipt = {
        "experiment": "hsma_p13_pouw_benchmark_v2",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "node": args.node, "software_commit": commit,
        "backend": "solo node, CPU receipt band (HSMA_TESTNET_CPU_FOLD=1), open policy",
        "milestone": "P13 (CA-R403): proof-generation cost, proof size and verification "
                     "cost measured SEPARATELY",
        "honesty": {
            "arithmetic": "EXACT FIELD ARITHMETIC (F_p) on CPU — NOT an FP16/FP32 GPU "
                          "benchmark; the numbers answer what VERIFICATION costs relative "
                          "to COMPUTE, not inference speed vs a GPU cloud",
            "proof_wire_size": "the STRUCTURAL size is measured (proof_struct_bytes); the "
                               "claim proof's WIRE serialization still rides the epoch fold "
                               "(P1-13) — the transport accounting is stated as "
                               "not-yet-exposed, not guessed (CA-R400/CA-R403)",
            "verify_latency_includes": "queue + fold pacing at k=10 claims/epoch on one "
                                       "solo node; the INTERNAL breakdown excludes it",
            "honest_finding": "at these CPU-band sizes the dominant verification cost is the "
                              "dominant_cost field per size — the proof path has not yet "
                              "demonstrated an economic advantage over plain recomputation "
                              "at SMALL scales; that question is owned, not avoided",
        },
        "summary_by_n": summary,
        "per_claim": rows,
        "node_log": {"settled_macs_total_run": settled_total},
        "gates": [{"gate": g[0], "pass": g[1]} for g in gates],
        "verdict": ("MEASURED SEPARATELY: the verifier's GEMM recompute, the sum-check "
                    "generation and the crypto verification are now distinct numbers per "
                    "size, bound to each claim — the economics table the review asked for."
                    if ok else "VERDICT: FAIL/PARTIAL — failing gates above"),
        "api_key": "REDACTED (policy: never stored or logged)",
    }
    receipt["provenance"] = prov   # CA-R404: the block rides the receipt itself
    out = json.dumps(receipt, indent=1)
    if re.search(r"hsma_[0-9a-f]{20,}", out):
        raise SystemExit("FATAL: receipt contains an API-key pattern — refusing to write")
    with open(args.receipt, "w") as f:
        f.write(out)
    print(f"   receipt -> {args.receipt} ({len(out)} bytes)")
    for name, v in gates:
        print(f"   [{'PASS' if v else 'FAIL'}] {name}")
    print(f"   {receipt['verdict']}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
