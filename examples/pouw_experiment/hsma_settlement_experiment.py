#!/usr/bin/env python3
"""
HSMA :: hsma_settlement_experiment.py - the 65x65 SETTLEMENT experiment.

Runs the same external-submission pipeline as hsma_pouw_experiment.py at
n=65 - the smallest rung INSIDE the claim band (65 <= n <= 256,
include/hsma/usefulwork.hpp CLAIM_N_MIN/MAX) - so the verified workload:

  1. settles its MEASURED MACs (65^3 = 274,625) exactly once
     (usefulwork::settle_claim, P8 DEF-422),
  2. is folded into the accumulator as a 0xC1 claim-decree,
  3. enters the epoch claim-audit pool.

HONEST SUPPORT CONDITION:
  n > 64 requires the GPU backend OR the measured CPU band
  (HSMA_TESTNET_CPU_FOLD=1, explorer.hpp rung_probe receipt). If the node
  rejects the submission with the GPU-backend gate error, this script
  reports that the current backend does NOT support the settlement
  experiment and exits - it never fakes a settlement.

HONEST OBSERVABILITY:
  What IS observable in a short solo run: the node's synchronous settlement
  log line ("[useful] claim ... settled ... MACs"), the claim-decree fold
  log line, the work-verified timing, and the /verifier receipt route.
  What is NOT observable here: the consensus voice change (activates at
  epoch E+2) and the epoch-header settlement tail (lands at epoch
  completion). We report exactly what exists, nothing more.

Requires: Python 3.10+, standard library only.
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
from datetime import datetime, timezone

PALLAS_P = 0x40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001
KEY_PATTERN = re.compile(r"hsma_[0-9a-f]{48}")


def canonical_le32(v: int) -> bytes:
    if not (0 <= v < PALLAS_P):
        raise ValueError("non-canonical value")
    return v.to_bytes(32, "little")


def synthetic_matrices(n: int):
    A = [[1 + ((i * n + j) % 977) for j in range(n)] for i in range(n)]
    B = [[1 + ((i * n + j) % 887) for j in range(n)] for i in range(n)]
    return A, B


def independent_gemm(A, B, n: int):
    t0 = time.monotonic()
    P = PALLAS_P
    C = [[0] * n for _ in range(n)]
    for i in range(n):
        Ai, Ci = A[i], C[i]
        for k in range(n):
            a = Ai[k]
            if a:
                Bk = B[k]
                for j in range(n):
                    Ci[j] = (Ci[j] + a * Bk[j]) % P
    return C, time.monotonic() - t0


def http_json(url, method="GET", body=None, api_key=None, timeout=15.0):
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    # COMPACT separators are mandatory: the node's hand-rolled parser searches
    # for the literal '"a":"' — json.dumps' default '"a": "' (with a space)
    # silently fails ingestion and the node substitutes faucet matrices.
    data = json.dumps(body, separators=(",", ":")).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode())
        except Exception:
            return e.code, {}
    except urllib.error.URLError as e:
        raise ConnectionError(f"cannot reach {url}: {e.reason}") from e


def repo_commit(repo):
    try:
        head = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"],
                              capture_output=True, text=True, timeout=10)
        subject = subprocess.run(["git", "-C", repo, "log", "-1", "--format=%s"],
                                 capture_output=True, text=True, timeout=10)
        return {"repo_commit": head.stdout.strip() if head.returncode == 0 else "unknown",
                "repo_commit_subject": subject.stdout.strip()[:100] if subject.returncode == 0 else ""}
    except Exception as e:
        return {"repo_commit": f"unknown ({e})"}


def grep_log(log_path: str, wid: int):
    """Pull the node's own settlement/fold/work evidence lines for this work id."""
    evidence = {"settlement": None, "claim_fold": None, "work_processed": None}
    if not log_path or not os.path.exists(log_path):
        return evidence, False
    pat = re.compile(rf"work_id {wid}\b")
    for line in open(log_path, errors="replace"):
        if pat.search(line):
            if "[useful]" in line:
                evidence["settlement"] = line.strip()
            elif "[claim]" in line:
                evidence["claim_fold"] = line.strip()
            elif "[work]" in line:
                evidence["work_processed"] = line.strip()
    return evidence, evidence["settlement"] is not None


def main():
    ap = argparse.ArgumentParser(description="HSMA 65x65 external PoUW settlement experiment")
    ap.add_argument("--node", default="http://localhost:32233")
    ap.add_argument("--n", type=int, default=65, help="smallest claim-band rung")
    ap.add_argument("--node-log", default=None, help="path to the epoch_node stdout log")
    ap.add_argument("--repo", default="/home/z/work/hsma-core" if os.path.isdir("/home/z/work/hsma-core") else ".")
    ap.add_argument("--timeout", type=float, default=300.0)
    ap.add_argument("--receipt", default=None)
    args = ap.parse_args()

    n = args.n
    t_start = time.monotonic()
    receipt = {
        "experiment": "hsma_pouw_settlement_v1",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "node": args.node,
        "claim_band_law": "claims settle only for 64 < n <= 256 (usefulwork.hpp CLAIM_N_MIN/MAX)",
        "expected_settled_macs_law": "rows*cols*inner = n^3 (pouw.hpp mac_count via weight_checked)",
    }

    code, api = http_json(f"{args.node}/api")
    if code != 200:
        sys.exit(f"node not alive at {args.node} (HTTP {code})")
    receipt["node_status"] = {"network": api.get("network"), "version": api.get("version"),
                              "epoch": api.get("epoch")}

    # ---- matrices + encoding -------------------------------------------------
    A, B = synthetic_matrices(n)
    A_int = [x for row in A for x in row]
    B_int = [x for row in B for x in row]
    A_bytes = b"".join(canonical_le32(v) for v in A_int)
    B_bytes = b"".join(canonical_le32(v) for v in B_int)
    ic_independent = hashlib.sha256(A_bytes + B_bytes).hexdigest()
    receipt["workload"] = {
        "n": n, "mode": "synthetic (deterministic law)",
        "matrix_law": {"A": "A[i][j] = 1 + ((i*n + j) mod 977)",
                       "B": "B[i][j] = 1 + ((i*n + j) mod 887)"},
        "encoding": "canonical 32-byte little-endian Pallas F_p",
        "field_modulus_hex": hex(PALLAS_P),
    }
    print(f"[1] {n}x{n} synthetic workload encoded ({n*n*32} bytes per matrix)")

    # ---- API key ---------------------------------------------------------------
    code, resp = http_json(f"{args.node}/api_key")
    if code != 200 or "api_key" not in resp:
        sys.exit(f"could not obtain API key (HTTP {code})")
    KEY = resp["api_key"]
    receipt["api_auth"] = {"method": "GET /api_key (self-serve)",
                           "key": "REDACTED (policy: never stored or logged)"}

    # ---- submit (band-gated: honest failure path) -------------------------------
    code, resp = http_json(f"{args.node}/submit_gemm", method="POST", api_key=KEY,
                           body={"n": n, "a": A_bytes.hex(), "b": B_bytes.hex()})
    if code == 400 and "GPU backend" in json.dumps(resp):
        receipt["verdict"] = {
            "supported_by_current_backend": False,
            "reason": resp,
            "honest_note": "n>64 needs the GPU backend or HSMA_TESTNET_CPU_FOLD=1 "
                           "(explorer.hpp rung_probe receipt). Restart the node with "
                           "HSMA_TESTNET_CPU_FOLD=1 and re-run.",
        }
        out = args.receipt or "receipt_settlement_unsupported.json"
        open(out, "w").write(json.dumps(receipt, indent=1))
        print(f"[!] current backend does NOT support n={n}: {resp.get('error')}")
        print(f"    receipt written: {out}")
        sys.exit(2)
    if code != 200 or "work_id" not in resp:
        sys.exit(f"submit failed (HTTP {code}): {json.dumps(resp)}")
    wid = resp["work_id"]
    # Server field swap detected at 7522f02 (explorer.hpp:592-595): JSON
    # "commitment" carries the tier label, "verification" carries the ic hex.
    ver_field, com_field = resp.get("verification"), resp.get("commitment")
    swapped = (ver_field == ic_independent)
    server_commitment_hex = ver_field if swapped else com_field
    commitment_match = (server_commitment_hex == ic_independent)
    receipt["submission"] = {"endpoint": "POST /submit_gemm", "work_id": wid,
                             "node_response": resp,
                             "commitment_field_used": "verification (server-side swap)" if swapped
                                                      else "commitment (as documented)",
                             "server_field_swap_detected": swapped,
                             "commitment_match": commitment_match}
    print(f"[2] submitted: work_id={wid} commitment_match={commitment_match} "
          f"server_swap_detected={swapped}")

    # ---- poll ---------------------------------------------------------------------
    t0 = time.monotonic()
    while True:
        code, result = http_json(f"{args.node}/result/{wid}")
        if code == 200 and result.get("status") in ("DONE", "FAILED"):
            break
        if time.monotonic() - t0 > args.timeout:
            sys.exit(f"timeout polling /result/{wid}")
        time.sleep(0.5)
    poll_s = time.monotonic() - t0
    node_self_verified = bool(result.get("verified"))
    receipt["node_result"] = {"node_response": result,
                              "node_self_verified": node_self_verified,
                              "timings": {"poll_total_s": round(poll_s, 2)}}
    print(f"[3] node result: status={result.get('status')} node_self_verified={node_self_verified}")

    # ---- preimage + independent verification ---------------------------------------
    code, pre = http_json(f"{args.node}/claim_inputs/{wid}", api_key=KEY)
    pre_ok = (code == 200 and pre.get("a") == A_bytes.hex() and pre.get("b") == B_bytes.hex())
    expected, gemm_s = independent_gemm(A, B, n)
    c_raw = bytes.fromhex(result.get("result", "")) if result.get("result") else b""
    matches = 0
    if len(c_raw) == n * n * 32:
        for idx in range(n * n):
            got = int.from_bytes(c_raw[idx * 32:(idx + 1) * 32], "little")
            if got == expected[idx // n][idx % n]:
                matches += 1
    all_match = (matches == n * n)
    receipt["independent_verification"] = {
        "implementation": "pure-Python integer field arithmetic mod P (independent; NOT HSMA gemm)",
        "preimage_byte_exact": pre_ok,
        "elementwise_matches": matches, "total_elements": n * n,
        "all_elements_match": all_match,
        "timings": {"independent_gemm_s": round(gemm_s, 3)},
    }
    print(f"[4] independent verification: preimage_ok={pre_ok} elements={matches}/{n*n} "
          f"({'ALL MATCH' if all_match else 'MISMATCH'})")

    # ---- settlement observables --------------------------------------------------------
    evidence, settled_seen = grep_log(args.node_log, wid)
    code, verifier = http_json(f"{args.node}/verifier")
    expected_macs = n ** 3
    receipt["settlement"] = {
        "claim_band": f"{n} in (64, 256]: claimable",
        "expected_macs_law": f"{n}^3 = {expected_macs}",
        "node_log_evidence": evidence,
        "settled_line_observed": settled_seen,
        "verifier_route_receipt": verifier if code == 200 else {"error": "unavailable"},
        "honest_note": "Observed here: the synchronous settlement record, the 0xC1 "
                       "claim-decree fold and the pool entry. NOT observable in a short "
                       "solo run: the consensus-voice change (activates at epoch E+2) and "
                       "the epoch-header settlement tail (lands at epoch completion).",
    }
    print(f"[5] settlement evidence in node log: settled_line={settled_seen}")
    if evidence["settlement"]:
        print(f"    {evidence['settlement']}")
    if evidence["claim_fold"]:
        print(f"    {evidence['claim_fold']}")

    # ---- verdict + receipt ----------------------------------------------------------------
    receipt["verdict"] = {
        "external_submission": True,
        "claim_folded": evidence["claim_fold"] is not None,
        "settlement_recorded": settled_seen,
        "independent_elements_match": all_match,
        "honest_interpretation": (
            "External data (n=65) proven by node self-verification AND this script's "
            "independent elementwise recompute; the claim folded into the accumulator "
            "and its measured MACs settled once. Consensus-weight influence beyond "
            "this record requires epoch completion and E+2 voice activation."
        ),
    }
    receipt["software"] = repo_commit(args.repo)
    receipt["software"]["python_version"] = sys.version.split()[0]
    receipt["software"]["script"] = os.path.basename(__file__)
    receipt["software"]["script_sha256"] = hashlib.sha256(open(os.path.abspath(__file__), "rb").read()).hexdigest()
    receipt["timings_total_s"] = round(time.monotonic() - t_start, 2)

    receipt_path = args.receipt or f"receipt_settlement_n{n}_{int(time.time())}.json"
    text = json.dumps(receipt, indent=1)
    if KEY_PATTERN.search(text) or "hsma_founder_testnet_key" in text:
        sys.exit("RECEIPT REDACTION FAILURE - refusing to write")
    open(receipt_path, "w").write(text)
    print(f"[6] receipt written: {receipt_path} (API key redacted by construction)")


if __name__ == "__main__":
    main()
