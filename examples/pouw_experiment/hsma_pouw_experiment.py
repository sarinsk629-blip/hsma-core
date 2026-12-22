#!/usr/bin/env python3
"""
HSMA :: hsma_pouw_experiment.py - the first reproducible EXTERNAL PoUW experiment.

What this script does (and does not do) - read before trusting any output:

  1. Generates a deterministic n x n workload (A, B), or loads REAL quantized
     weights of a real open-source neural-network dense layer
     (DenseNet-121 fc1000, see densenet_fc1000_quant64.json) with --mode real-model.
  2. Encodes every element in HSMA's canonical 32-byte little-endian Pallas
     field representation (modulus extracted from generated/pallas_params_gen.hpp).
  3. Obtains an API key from the node's GET /api_key endpoint (self-serve).
     THE KEY IS NEVER PRINTED, LOGGED OR WRITTEN TO THE RECEIPT.
  4. Submits A and B through POST /submit_gemm (external data ingestion).
  5. Polls GET /result/{work_id} until completion or timeout.
  6. Retrieves the claim preimage via GET /claim_inputs/{work_id} and checks it
     byte-for-byte against the submitted matrices.
  7. Recomputes A x B with an INDEPENDENT pure-Python field-arithmetic
     implementation (no HSMA code involved) and compares EVERY output element
     with the C the node returned. Exact integer arithmetic mod P - never
     floating-point comparison.
  8. Writes a reproducible JSON receipt: dimensions, input commitment,
     work id, verification result, timings, software commit.

HONESTY BOUNDARY (do not skip):
  - The node's "verified": true on /result is the node's SELF-verification of a
    proof it generated itself. It is NOT independent verification.
  - The independent check in this script is: byte-exact preimage retrieval +
    elementwise recompute in a separate implementation. It proves the node
    computed the field GEMM correctly over the submitted encodings.
  - It does NOT prove succinctly (no proof object is transferred; verification
    is recompute-based with verifier-held arrays - see include/hsma/pouw.hpp
    honest-boundary comment).
  - At n <= 64 no claim is folded and nothing settles. Use
    hsma_settlement_experiment.py for the 65 x 65 settlement path.

Requires: Python 3.10+, standard library only.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# The Pallas base-field modulus, extracted from generated/pallas_params_gen.hpp
# (MOD limbs, little-endian u64: 0x8c46eb2100000001, 0x224698fc0994a8dd, 0, 0x4000000000000000)
# ---------------------------------------------------------------------------
PALLAS_P = 0x40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001

KEY_PATTERN = re.compile(r"hsma_[0-9a-f]{48}")


def canonical_le32(v: int) -> bytes:
    """HSMA canonical field encoding: value in [0, P), 32 bytes little-endian."""
    if not (0 <= v < PALLAS_P):
        raise ValueError(f"value {v} not canonical in F_p")
    return v.to_bytes(32, "little")


def field_from_le32(b: bytes) -> int:
    return int.from_bytes(b, "little")


# ---------------------------------------------------------------------------
# Deterministic synthetic matrices (documented law - reproducible everywhere)
# ---------------------------------------------------------------------------
def synthetic_matrices(n: int):
    A = [[1 + ((i * n + j) % 977) for j in range(n)] for i in range(n)]
    B = [[1 + ((i * n + j) % 887) for j in range(n)] for i in range(n)]
    law = {
        "A": "A[i][j] = 1 + ((i*n + j) mod 977)",
        "B": "B[i][j] = 1 + ((i*n + j) mod 887)",
        "note": "pure integers in [1, 977]; no modular wraparound: max inner sum 64*976*886 << P",
    }
    return A, B, law


# ---------------------------------------------------------------------------
# Real-model matrices: DenseNet-121 fc1000 (ImageNet classifier dense layer)
# ---------------------------------------------------------------------------
def real_model_matrices(artifact_path: str):
    if not os.path.exists(artifact_path):
        sys.exit(
            f"real-model artifact not found: {artifact_path}\n"
            "It ships next to this script (densenet_fc1000_quant64.json)."
        )
    art = json.load(open(artifact_path))
    def decode(blob):
        raw = base64.b64decode(blob)
        vals = list(struct.unpack(f"<{len(raw)}b", raw))  # signed int8
        return [[(v if v >= 0 else PALLAS_P + v) for v in vals[i * 64:(i + 1) * 64]] for i in range(64)]
    A = decode(art["blob_A"])
    B = decode(art["blob_B"])
    provenance = {
        "model": art["model"],
        "source_url": art["source_url"],
        "source_sha256": art["source_sha256"],
        "tensor": art["tensor"],
        "tensor_shape": art["tensor_shape"],
        "slice_A": art["slice_A"],
        "slice_B": art["slice_B"],
        "quantization": art["quantization"],
        "maxabs_used": art["maxabs_used"],
        "note": art["note"],
        "artifact_file": os.path.basename(artifact_path),
        "artifact_sha256": hashlib.sha256(open(artifact_path, "rb").read()).hexdigest(),
    }
    law = {"A": "real DenseNet-121 fc1000 weights slice (int8-quantized, negatives as P - v)",
           "B": "real DenseNet-121 fc1000 weights slice (int8-quantized, negatives as P - v)"}
    return A, B, law, provenance


# ---------------------------------------------------------------------------
# INDEPENDENT GEMM - pure Python field arithmetic, NO HSMA code involved.
# ---------------------------------------------------------------------------
def independent_gemm(A, B, n: int):
    t0 = time.monotonic()
    P = PALLAS_P
    C = [[0] * n for _ in range(n)]
    for i in range(n):
        Ai = A[i]
        Ci = C[i]
        for k in range(n):
            a = Ai[k]
            if a:
                Bk = B[k]
                for j in range(n):
                    Ci[j] = (Ci[j] + a * Bk[j]) % P
    return C, time.monotonic() - t0


def http_json(url: str, method: str = "GET", body: dict | None = None,
              api_key: str | None = None, timeout: float = 15.0):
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


def repo_commit(repo: str):
    try:
        head = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"],
                              capture_output=True, text=True, timeout=10)
        if head.returncode != 0:
            return {"repo_commit": "unknown (not a git repo)"}
        subject = subprocess.run(["git", "-C", repo, "log", "-1", "--format=%s"],
                                 capture_output=True, text=True, timeout=10)
        return {"repo_commit": head.stdout.strip(),
                "repo_commit_subject": subject.stdout.strip()[:100]}
    except Exception as e:
        return {"repo_commit": f"unknown ({e})"}


def main():
    ap = argparse.ArgumentParser(description="HSMA external PoUW GEMM experiment (64x64 default)")
    ap.add_argument("--node", default="http://localhost:32233", help="explorer base URL")
    ap.add_argument("--n", type=int, default=64, help="matrix dimension (<=64 stays in the fleet band)")
    ap.add_argument("--mode", choices=["synthetic", "real-model"], default="synthetic")
    ap.add_argument("--artifact", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                       "densenet_fc1000_quant64.json"))
    ap.add_argument("--repo", default="/home/z/work/hsma-core" if os.path.isdir("/home/z/work/hsma-core") else ".")
    ap.add_argument("--timeout", type=float, default=180.0, help="poll timeout seconds")
    ap.add_argument("--receipt", default=None, help="receipt output path")
    args = ap.parse_args()

    t_start = time.monotonic()
    n = args.n
    if args.mode == "real-model" and n != 64:
        sys.exit("real-model mode is fixed at n=64 (the fc1000 slice size)")

    receipt = {
        "experiment": "hsma_pouw_external_gemm_v1",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "node": args.node,
    }

    # ---- 0. node liveness -------------------------------------------------
    t0 = time.monotonic()
    code, api = http_json(f"{args.node}/api")
    if code != 200:
        sys.exit(f"node not alive at {args.node} (HTTP {code}). Start it: ./build/epoch_node 31233")
    receipt["node_status"] = {"network": api.get("network"), "version": api.get("version"),
                              "epoch": api.get("epoch")}
    print(f"[0] node alive: {api.get('network')} v{api.get('version')} epoch {api.get('epoch')}")

    # ---- 1. matrices -------------------------------------------------------
    provenance = None
    if args.mode == "synthetic":
        A, B, law = synthetic_matrices(n)
        print(f"[1] synthetic workload {n}x{n} (documented deterministic law)")
    else:
        A, B, law, provenance = real_model_matrices(args.artifact)
        n = 64
        print(f"[1] REAL-MODEL workload {n}x{n}: DenseNet-121 fc1000 quantized weight slices")

    # ---- 2. canonical field encoding ---------------------------------------
    A_int = [x for row in A for x in row]
    B_int = [x for row in B for x in row]
    for v in A_int + B_int:
        if not (0 <= v < PALLAS_P):
            sys.exit("non-canonical value generated - bug")
    A_bytes = b"".join(canonical_le32(v) for v in A_int)
    B_bytes = b"".join(canonical_le32(v) for v in B_int)
    a_hex, b_hex = A_bytes.hex(), B_bytes.hex()
    ic_independent = hashlib.sha256(A_bytes + B_bytes).hexdigest()
    receipt["workload"] = {
        "n": n, "mode": args.mode, "matrix_law": law,
        "encoding": "canonical 32-byte little-endian Pallas F_p",
        "field_modulus_hex": hex(PALLAS_P),
        "field_modulus_source": "generated/pallas_params_gen.hpp (MOD limbs, LE64)",
        "a_bytes": len(A_bytes), "b_bytes": len(B_bytes),
    }
    if provenance:
        receipt["workload"]["provenance"] = provenance
    print(f"[2] encoded canonical LE32: A {len(A_bytes)}B, B {len(B_bytes)}B; ic(SHA256 A||B)={ic_independent[:16]}...")

    # ---- 3. API key (self-serve; never printed) ----------------------------
    t0 = time.monotonic()
    code, resp = http_json(f"{args.node}/api_key")
    if code != 200 or "api_key" not in resp:
        sys.exit(f"could not obtain API key (HTTP {code})")
    KEY = resp["api_key"]
    receipt["api_auth"] = {"method": "GET /api_key (self-serve)",
                           "key": "REDACTED (policy: never stored or logged)"}
    print(f"[3] API key obtained (redacted everywhere)")

    # ---- 4. submit ----------------------------------------------------------
    t0 = time.monotonic()
    code, resp = http_json(f"{args.node}/submit_gemm", method="POST", api_key=KEY,
                           body={"n": n, "a": a_hex, "b": b_hex})
    submit_s = time.monotonic() - t0
    if code != 200 or "work_id" not in resp:
        sys.exit(f"submit failed (HTTP {code}): {json.dumps(resp)}")
    wid = resp["work_id"]
    # SERVER DEFECT observed at repo commit 7522f02 (explorer.hpp:592-595):
    # the snprintf passes the tier label and the ic hex in swapped order, so
    # the JSON key "commitment" carries the tier LABEL ("fleet"/"anchor-only")
    # and the JSON key "verification" carries the commitment HEX. This script
    # detects the swap, checks the commitment against the field that actually
    # carries it, and records the defect honestly instead of masking it.
    ver_field, com_field = resp.get("verification"), resp.get("commitment")
    swapped = (ver_field == ic_independent)
    if swapped:
        server_commitment_hex = ver_field
        commitment_field_used = "verification (server-side swap detected)"
        tier_label = com_field
    else:
        server_commitment_hex = com_field
        commitment_field_used = "commitment (as documented)"
        tier_label = ver_field
    commitment_match = (server_commitment_hex == ic_independent)
    receipt["submission"] = {
        "endpoint": "POST /submit_gemm", "work_id": wid,
        "node_response": {k: v for k, v in resp.items()},
        "commitment_independent_sha256_A_concat_B": ic_independent,
        "commitment_field_used": commitment_field_used,
        "server_field_swap_detected": swapped,
        "server_field_swap_note": "explorer.hpp:592-595 snprintf passes (tier, ic_hex) "
                                  "into (\"commitment\", \"verification\") in swapped order",
        "commitment_match": commitment_match,
        "tier_label": tier_label,
        "timings": {"submit_s": round(submit_s, 3)},
    }
    print(f"[4] submitted: work_id={wid} ingested={resp.get('ingested')} tier={tier_label} "
          f"commitment_match={commitment_match} server_swap_detected={swapped}")

    # ---- 5. poll result -----------------------------------------------------
    t0 = time.monotonic()
    result = None
    while True:
        code, result = http_json(f"{args.node}/result/{wid}")
        if code == 200 and result.get("status") in ("DONE", "FAILED"):
            break
        if time.monotonic() - t0 > args.timeout:
            sys.exit(f"timeout polling /result/{wid}")
        time.sleep(0.5)
    poll_s = time.monotonic() - t0
    node_self_verified = bool(result.get("verified"))
    c_hex = result.get("result", "")
    receipt["node_result"] = {
        "endpoint": f"GET /result/{wid}",
        "node_response": result,
        "node_self_verification_label": "node_self_verification (the node proved AND verified in-process; NOT independent)",
        "node_self_verified": node_self_verified,
        "timings": {"poll_total_s": round(poll_s, 3)},
    }
    print(f"[5] result: status={result.get('status')} node_self_verified={node_self_verified} "
          f"(poll {poll_s:.1f}s)  <- node SELF-check, not independent")

    # ---- 6. claim preimage ---------------------------------------------------
    code, pre = http_json(f"{args.node}/claim_inputs/{wid}", api_key=KEY)
    preimage_a_match = preimage_b_match = False
    preimage_c_len = 0
    if code == 200:
        preimage_a_match = (pre.get("a") == a_hex)
        preimage_b_match = (pre.get("b") == b_hex)
        preimage_c_len = len(pre.get("c", "")) // 2
    receipt["claim_preimage"] = {
        "endpoint": f"GET /claim_inputs/{wid}",
        "fetched": code == 200,
        "a_byte_exact_match": preimage_a_match,
        "b_byte_exact_match": preimage_b_match,
        "c_bytes": preimage_c_len,
        "purpose": "the preimage any independent verifier needs to re-verify the claim",
    }
    print(f"[6] claim_inputs: fetched={code == 200} a_match={preimage_a_match} b_match={preimage_b_match}")

    # ---- 7-9. INDEPENDENT verification (pure Python field arithmetic) -------
    expected, gemm_s = independent_gemm(A, B, n)
    t0 = time.monotonic()
    if not c_hex:
        sys.exit("node returned no result bytes - cannot compare")
    c_raw = bytes.fromhex(c_hex)
    if len(c_raw) != n * n * 32:
        sys.exit(f"result length {len(c_raw)} != expected {n*n*32}")
    matches = 0
    mismatches = []
    for idx in range(n * n):
        got = field_from_le32(c_raw[idx * 32:(idx + 1) * 32])
        if got == expected[idx // n][idx % n]:
            matches += 1
        elif len(mismatches) < 5:
            mismatches.append({"index": idx, "node": got, "expected": expected[idx // n][idx % n]})
    verify_s = time.monotonic() - t0
    all_match = (matches == n * n)
    receipt["independent_verification"] = {
        "implementation": "pure-Python integer field arithmetic mod P (independent; NOT HSMA gemm, NOT floating-point)",
        "elementwise_matches": matches,
        "total_elements": n * n,
        "all_elements_match": all_match,
        "mismatches_first": mismatches,
        "timings": {"independent_gemm_s": round(gemm_s, 3), "elementwise_compare_s": round(verify_s, 3)},
    }
    print(f"[7] independent field GEMM (pure Python): {gemm_s:.2f}s")
    print(f"[8] elementwise compare: {matches}/{n*n} elements match "
          f"({'ALL MATCH' if all_match else 'MISMATCH'})")

    # ---- 10. receipt ----------------------------------------------------------
    receipt["verdict"] = {
        "external_submission": True,
        "external_data_accepted_and_proven": node_self_verified and all_match and commitment_match,
        "honest_interpretation": (
            "The node proved and self-verified a GemmProofV2 over the SUBMITTED A/B; "
            "this script INDEPENDENTLY recomputed A x B mod P elementwise and checked the "
            "input commitment. That is recompute-based independent verification with "
            "verifier-held arrays; it is not a succinct-proof check."
        ),
    }
    receipt["software"] = repo_commit(args.repo)
    receipt["software"]["python_version"] = sys.version.split()[0]
    receipt["software"]["script"] = os.path.basename(__file__)
    receipt["software"]["script_sha256"] = hashlib.sha256(open(os.path.abspath(__file__), "rb").read()).hexdigest()
    receipt["timings_total_s"] = round(time.monotonic() - t_start, 3)

    receipt_path = args.receipt or f"receipt_{args.mode}_n{n}_{int(time.time())}.json"
    text = json.dumps(receipt, indent=1)
    if KEY_PATTERN.search(text) or "hsma_founder_testnet_key" in text:
        sys.exit("RECEIPT REDACTION FAILURE - refusing to write")
    with open(receipt_path, "w") as f:
        f.write(text)
    print(f"[9] receipt written: {receipt_path} (API key redacted by construction)")


if __name__ == "__main__":
    main()
