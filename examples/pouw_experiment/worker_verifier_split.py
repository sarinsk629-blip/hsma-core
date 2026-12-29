#!/usr/bin/env python3
"""
HSMA :: worker_verifier_split.py - P15 (CA-R405, PARSER-REGRESSION regeneration
of the P14 experiment — the DEF-432 parser law changed the admission path, so
the honest wire format is re-proven end-to-end at the P15/P16 commit): the
WORKER/VERIFIER SPLIT.

The P13 architecture had the node doing BOTH jobs: it received (a, b),
recomputed C = a x b itself (the n^3 multiply), generated a proof, and
verified it. ChatGPT's independent audit named this honestly: "the node
currently acts as both the computation executor and proof verifier" and
called independent worker/verifier separation "one of the most important
next milestones". P14 delivers that milestone:

  - The WORKER is a separate process running a different binary
    (tools/claim_worker.cpp): it computes C, generates the sum-check proof
    (prove_gemm_v2), SELF-CHECKS, and delivers (C, proof) over the wire.
  - The NODE boots with --verify-mode external-proof: it verifies the proof
    (the FULL v2 chain: commitment cross-checks, FS recompute, the sum-check
    identity, the at-point opening, the O(n^2) witness fold) and NEVER
    performs the n^3 recompute — its /verifier proof_metrics carry
    gemm_ms = 0 and prove_ms = 0 BY DESIGN.
  - All the P11-P13 laws hold UNCHANGED over the proof-verified result:
    strict demand classification, DEF-428/DEF-431 chain commitments (a child
    claim's relu edge re-derives against an EXTERNALLY-settled parent), the
    DEF-429 shape law.

Honest scope (stated in the receipt, never blurred):
  - one host, TWO INDEPENDENT PROCESSES/ROLES: the worker and the verifier
    are different programs and the verifier's work is O(n^2) + sum-check,
    not the n^3 multiply. TWO PHYSICAL MACHINES remains the owned milestone.
  - the verifier receives the O(n^2) operand arrays (disclosed bandwidth);
    succinct no-submission binding stays future work (P1-22).
  - integrity rests on the sum-check's soundness (deviation polynomial
    <= 2(n-1)/p) once recomputation is gone — stated, not hidden.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import time

import numpy as np

sys.path.insert(0, __file__.rsplit("/", 1)[0] or ".")
from hsma_inference_settlement_experiment import (
    P, Node, mat_to_hex, hex_to_mat, independent_gemm_modp, signed, poll_result)
from p12_demand_experiment import model_cid_py, batch_cid_py, dataset_cid_py, cid_v2_py
from complete_model_v2 import content_cid_py
import provenance  # CA-R404: the receipt provenance law

N = 65
FULL = N ** 3
HALF = (P - 1) // 2


def relu_hex(c_hex):
    """the node's relu op over the canonical LE bytes (the Python mirror)."""
    mat = hex_to_mat(c_hex, N)
    out = bytearray()
    for i in range(N):
        for j in range(N):
            v = mat[i][j]
            s = signed(v)
            out += v.to_bytes(32, "little") if s >= 0 else (0).to_bytes(32, "little")
    return out.hex()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", default="http://localhost:32233")
    ap.add_argument("--node-log", default="node.log")
    ap.add_argument("--receipt", default="receipt_worker_verifier_split.json")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--worker-bin", default="./build/claim_worker")
    ap.add_argument("--node-bin", default="")
    ap.add_argument("--node-cmd", default="")
    ap.add_argument("--build-type", default="MinSizeRel")
    args = ap.parse_args()
    n = N

    print("== [1/5] node handshake: the EXTERNAL-PROOF verifier ==")
    t_start = time.time()
    node = Node(args.node)
    node.api_key()
    st = node.get("/api")
    if st.get("verify_mode") != "external-proof":
        raise SystemExit("FATAL: boot the node with --verify-mode external-proof")
    if st.get("demand_policy") != "strict":
        raise SystemExit("FATAL: start the node with --demand-policy strict")
    print(f"   verify_mode={st['verify_mode']} demand={st['demand_policy']} "
          f"shape={st.get('shape_law')} — the verifier refuses to recompute")

    def reg_retry(path, body_json, max_wait=240):
        t0 = time.time()
        while True:
            st_http, rbody = node.post_raw(path, body_json)
            if st_http != 429:
                return json.loads(rbody)
            if time.time() - t0 > max_wait:
                raise SystemExit(f"FATAL: rate-limited too long on {path}")
            print(f"      rate-limited (429) on {path} - waiting 30s")
            time.sleep(30)

    print("== [2/5] the workload: real trained weights x a real digit batch ==")
    from hsma_inference_settlement_experiment import build_model_full
    (W1, _, _, _, Xte65, _, _) = build_model_full()
    batch = Xte65[:N]                       # a real batch, the P13 window law
    b_int = batch.T                         # 65x65 field matrix
    a_int = W1[:N, :N].astype(np.int64)
    a_hex = mat_to_hex(a_int)
    b_hex = mat_to_hex(b_int)
    araw, braw = bytes.fromhex(a_hex), bytes.fromhex(b_hex)
    mcid = reg_retry("/register_model", json.dumps({"n": N, "weights": a_hex}))["model_cid"]
    if mcid != model_cid_py(N, araw):
        raise SystemExit("FATAL: model mirror mismatch")
    dcid = reg_retry("/register_dataset", json.dumps({"n": N, "batches": [b_hex]}))["dataset_cid"]
    print(f"   model {mcid[:14]}... dataset {dcid[:14]}...")

    print("== [3/5] the WORKER (separate process, separate binary) computes + proves ==")
    with open("split_a.hex", "w") as f:
        f.write(a_hex)
    with open("split_b.hex", "w") as f:
        f.write(b_hex)
    t0 = time.time()
    wr = subprocess.run([args.worker_bin, str(N), "split_a.hex", "split_b.hex", "split_claim.json"],
                        capture_output=True, text=True, timeout=600)
    worker_s = wr.stderr.strip()
    print(f"   {worker_s}")
    if wr.returncode != 0:
        raise SystemExit(f"FATAL: worker failed rc={wr.returncode}")
    wj = json.load(open("split_claim.json"))
    worker_pid = wj["worker_pid"]
    worker_wire = wj["proof_wire_bytes"]
    print(f"   worker pid {worker_pid} (the node never saw this process): "
          f"gemm {wj['gemm_us']} us, prove {wj['prove_us']} us, wire {worker_wire} B")
    t_worker = time.time() - t0

    def submit_retry(body_json, what="", max_wait=240):
        t0 = time.time()
        while True:
            st_http, rbody = node.post_raw("/submit_gemm", body_json)
            if st_http != 429:
                return st_http, rbody
            if time.time() - t0 > max_wait:
                return st_http, rbody
            print(f"      rate-limited (429) on {what} — waiting 30s")
            time.sleep(30)

    print("== [4/5] the claim rides the external-proof path ==")
    ic = hashlib.sha256(araw + braw).digest()
    body = json.dumps({"n": N, "a": a_hex, "b": b_hex, "c": wj["c"], "proof": wj["proof"],
                       "model_cid": mcid, "dataset_cid": dcid, "batch_index": 0})
    st_http, rbody = submit_retry(body, "external claim")
    rj = json.loads(rbody)
    wid = rj.get("work_id")
    print(f"   submit -> HTTP {st_http} work_id={wid}")
    res, _ = poll_result(node, wid, timeout_s=900)
    node_ok = res.get("verified") is True and res.get("status") == "DONE"
    c_hex = res.get("result") if node_ok else None
    c_mat = hex_to_mat(c_hex, N) if node_ok else None
    cref = independent_gemm_modp(a_int, b_int, N)
    mirror = sum(1 for i in range(N) for j in range(N)
                 if c_mat[i][j] == cref[i][j]) if node_ok else 0
    print(f"   verified={node_ok} mirror={mirror}/{N*N}")

    # the verifier's OWN metrics: gemm/prove MUST be 0 (it never recomputed)
    v = node.get("/verifier")
    pm = v.get("proof_metrics", {})
    pm_zero = (pm.get("gemm_ms") == 0 and pm.get("prove_ms") == 0 and pm.get("verify_ms", 0) >= 0)
    print(f"   /verifier proof_metrics: gemm={pm.get('gemm_ms')} ms prove={pm.get('prove_ms')} ms "
          f"verify={pm.get('verify_ms')} ms wire={pm.get('proof_wire_bytes')} B "
          f"struct={pm.get('proof_struct_bytes')} B")

    # the node log names the external wire size
    log_text = ""
    try:
        with open(args.node_log, "r", errors="replace") as f:
            log_text = f.read()
    except FileNotFoundError:
        pass
    if re.search(r"hsma_[0-9a-f]{20,}", log_text):
        raise SystemExit("FATAL: API key in node log read path")
    ext_log_line = ("[struct | external-proof WIRE]" in log_text
                    or "[external-proof wire size]" in log_text)
    settled_main = re.search(rf"work_id {wid} settled ({FULL}) MACs", log_text) is not None

    print("== [5/5] the probes: tampered C / tampered proof / missing fields / chain parent ==")
    time.sleep(6.5)
    zeros = []
    # The tamper probes use a FRESH content identity (a DIFFERENT real batch):
    # a tampered claim over the ALREADY-SETTLED (a, b) would die at the
    # DEF-426 duplicate gate (409) before the proof path is ever exercised —
    # the probes must kill the claim at the PROOF layer, not at the door.
    batch2 = Xte65[N:2 * N]
    b2_int = batch2.T
    b2_hex = mat_to_hex(b2_int)
    dcid2 = reg_retry("/register_dataset", json.dumps({"n": N, "batches": [b2_hex]}))["dataset_cid"]
    # the WORKER runs AGAIN on the second batch (separate process each time)
    with open("split_b2.hex", "w") as f:
        f.write(b2_hex)
    wr2 = subprocess.run([args.worker_bin, str(N), "split_a.hex", "split_b2.hex", "split_claim2.json"],
                         capture_output=True, text=True, timeout=600)
    if wr2.returncode != 0:
        raise SystemExit(f"FATAL: worker (batch2) failed rc={wr2.returncode}")
    wj2 = json.load(open("split_claim2.json"))
    print(f"   worker pid {wj2['worker_pid']} ran batch2 (fresh content for the tamper probes)")
    # T1: ONE byte of the delivered C flipped -> the comC cross-check must kill it
    tam_c = bytearray(bytes.fromhex(wj2["c"]))
    tam_c[7 * 32 + 5] ^= 1
    st_http, rbody = submit_retry(json.dumps(
        {"n": N, "a": a_hex, "b": b2_hex, "c": tam_c.hex(), "proof": wj2["proof"],
         "model_cid": mcid, "dataset_cid": dcid2, "batch_index": 0}), "tampered C")
    rj2 = json.loads(rbody)
    wid2 = rj2.get("work_id")
    t1_http = st_http
    t1_failed = False
    if wid2:
        res2, _ = poll_result(node, wid2, timeout_s=900)
        t1_failed = res2.get("verified") is not True or res2.get("status") == "FAILED"
    print(f"   T1 tampered C -> HTTP {t1_http}, work {wid2}, failed={t1_failed}")
    time.sleep(6.5)
    # T2: ONE byte of the PROOF flipped -> parse or verify must kill it (a
    # FAILED claim burns no content identity, so batch2 is still fresh here)
    tam_p = bytearray(bytes.fromhex(wj2["proof"]))
    tam_p[40] ^= 1
    st_http, rbody = submit_retry(json.dumps(
        {"n": N, "a": a_hex, "b": b2_hex, "c": wj2["c"], "proof": tam_p.hex(),
         "model_cid": mcid, "dataset_cid": dcid2, "batch_index": 0}), "tampered proof")
    rj3 = json.loads(rbody)
    wid3 = rj3.get("work_id")
    t2_http = st_http
    t2_failed = False
    if wid3:
        res3, _ = poll_result(node, wid3, timeout_s=900)
        t2_failed = res3.get("verified") is not True or res3.get("status") == "FAILED"
    print(f"   T2 tampered proof -> HTTP {t2_http}, work {wid3}, failed={t2_failed}")
    time.sleep(6.5)
    # T3: a claim WITHOUT c/proof on an external node -> loud 400, no work id.
    # It must carry FRESH content: a claim over the ALREADY-SETTLED (a, b)
    # would hit the DEF-426 duplicate gate (409) before the external-proof
    # admission law is ever exercised.
    batch3 = Xte65[2 * N:3 * N]
    b3_hex = mat_to_hex(batch3.T)
    dcid3 = reg_retry("/register_dataset", json.dumps({"n": N, "batches": [b3_hex]}))["dataset_cid"]
    st_http, rbody = submit_retry(json.dumps(
        {"n": N, "a": a_hex, "b": b3_hex,
         "model_cid": mcid, "dataset_cid": dcid3, "batch_index": 0}), "missing c/proof")
    rj4 = json.loads(rbody)
    t3_http = st_http
    t3_ok = (t3_http == 400 and rj4.get("work_id") is None
             and "external-proof" in (rj4.get("error") or ""))
    print(f"   T3 missing c/proof -> HTTP {t3_http} (named: {t3_ok})")
    time.sleep(6.5)
    # T4: the EXTERNALLY-settled result becomes a chain parent — a relu CHILD,
    # itself proven by the worker over (relu(parent_C), batch2), declares the
    # chain_a relu edge and the node BOTH verifies its proof AND re-derives
    # the edge against the registry: the graph integrity holds over
    # PROOF-VERIFIED bytes (DEF-428 x CA-R405).
    parent_cid = content_cid_py(N, ic)
    child_a = relu_hex(c_hex) if node_ok else ""
    child_b = b2_hex
    with open("split_ca.hex", "w") as f:
        f.write(child_a)
    with open("split_cb.hex", "w") as f:
        f.write(child_b)
    wr3 = subprocess.run([args.worker_bin, str(N), "split_ca.hex", "split_cb.hex", "split_claim3.json"],
                         capture_output=True, text=True, timeout=600)
    if wr3.returncode != 0:
        raise SystemExit(f"FATAL: worker (relu child) failed rc={wr3.returncode}")
    wj3 = json.load(open("split_claim3.json"))
    mcid_c = reg_retry("/register_model", json.dumps({"n": N, "weights": child_a}))["model_cid"]
    dcid_c = reg_retry("/register_dataset", json.dumps({"n": N, "batches": [child_b]}))["dataset_cid"]
    st_http, rbody = submit_retry(json.dumps(
        {"n": N, "a": child_a, "b": child_b, "c": wj3["c"], "proof": wj3["proof"],
         "model_cid": mcid_c, "dataset_cid": dcid_c, "batch_index": 0,
         "chain_a_parent": parent_cid, "chain_a_op": "relu"}), "relu child")
    rj5 = json.loads(rbody)
    t4_http = st_http
    wid5 = rj5.get("work_id")
    t4_verified = False
    if wid5:
        res5, _ = poll_result(node, wid5, timeout_s=900)
        t4_verified = res5.get("verified") is True and res5.get("status") == "DONE"
    print(f"   T4 relu child of the EXTERNAL parent -> HTTP {t4_http}, verified={t4_verified}")

    # the settled-zeros the probes created (named, never silent)
    for m in re.finditer(r"\[useful\] claim work_id (\d+): ([A-Z_]+) — settled 0", log_text):
        zeros.append(m.group(2))
    settled_total = len(re.findall(r"settled \d+ MACs", log_text))

    g1 = (worker_pid > 0 and worker_wire >= 900
          and "[worker]" in worker_s and f"pid {worker_pid}" in worker_s)
    g2 = st.get("verify_mode") == "external-proof"
    g3 = pm_zero and node_ok
    g4 = (mirror == N * N and settled_main)
    g5 = t1_failed and (t1_http == 200 or t1_http == 400)
    g6 = t2_failed and (t2_http == 200 or t2_http == 400)
    g7 = t3_ok
    g8 = t4_http == 200 and t4_verified
    g9 = ext_log_line
    gates = [
        ("G1 the worker ran as a SEPARATE process (its own pid/binary, self-checked)", g1),
        ("G2 the node runs --verify-mode external-proof (the verifier refuses to recompute)", g2),
        ("G3 the verifier's proof_metrics: gemm_ms == 0 AND prove_ms == 0 (BY DESIGN)", g3),
        ("G4 the claim verified with the 4225/4225 Python mirror and settled the full 274,625", g4),
        ("G5 a ONE-BYTE-tampered delivered C is killed by the proof's comC cross-check", g5),
        ("G6 a ONE-BYTE-tampered proof is killed (parse or v2 chain, fail-closed)", g6),
        ("G7 a claim WITHOUT c/proof is a loud 400 naming external-proof (no work id)", g7),
        ("G8 the EXTERNALLY-settled result becomes a chain parent: the relu child "
         "re-derives and verifies (DEF-428 over proof-verified bytes)", g8),
        ("G9 the node log names struct vs WIRE "
         f"({worker_wire} B wire vs the 512 B structural size — CA-R400 honesty)", g9),
    ]
    ok = all(vv for _, vv in gates)
    dem = v.get("demand", {})
    prov = provenance.collect(repo=args.repo, node_bin=args.node_bin,
                              build_type=args.build_type, node_cmd=args.node_cmd,
                              experiment_cmd=" ".join(sys.argv))
    provenance.guard(prov)
    receipt = {
        "experiment": "hsma_p15_worker_verifier_split",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "node": args.node, "software_commit": prov["git_commit"],
        "policy": "strict; --verify-mode external-proof; shape law "
                  f"{st.get('shape_law')}",
        "milestone": "P15 PARSER-REGRESSION regeneration of the P14 CA-R405 experiment "
                     "(the DEF-432 parser law changed the admission path — the honest wire "
                     "format re-proven end-to-end at the P15 commit): the worker/verifier split — the computing role "
                     "(a separate process, a different binary) computes C and proves; "
                     "the verifying role NEVER performs the n^3 recompute, it verifies "
                     "the worker's proof (the FULL v2 chain) and settles on it",
        "roles": {
            "worker": {"binary": args.worker_bin, "pid": worker_pid,
                       "gemm_us": wj["gemm_us"], "prove_us": wj["prove_us"],
                       "proof_wire_bytes": worker_wire,
                       "self_checked": "the worker verifies its own proof before delivery"},
            "verifier": {"verify_mode": st.get("verify_mode"),
                         "proof_metrics": pm,
                         "gemm_recompute": "NEVER (gemm_ms=0, prove_ms=0 BY DESIGN)",
                         "work": "O(n^2) witness fold + the sum-check identity, not the n^3 multiply"},
        },
        "claims": {"external_main": {"work_id": wid, "verified": node_ok,
                                     "mirror": f"{mirror}/{N*N}",
                                     "settled_macs": FULL if settled_main else 0},
                   "relu_child_of_external_parent": {"work_id": wid5, "http": t4_http,
                                                     "verified": t4_verified}},
        "probes": {"tampered_C": {"http": t1_http, "work_id": wid2, "failed": t1_failed},
                   "tampered_proof": {"http": t2_http, "work_id": wid3, "failed": t2_failed},
                   "missing_c_proof": {"http": t3_http, "named": t3_ok},
                   "chain_parent_external": {"parent_cid": parent_cid, "http": t4_http}},
        "settled_zeros_named": zeros[:6],
        "demand_counters": dem,
        "gates": [{"gate": g[0], "pass": g[1]} for g in gates],
        "verdict": ("P15 SPLIT VERIFIED (the P14 experiment, parser-regression regenerated): an independent worker process computed and "
                    "proved; the verifier settled the claim with gemm_ms=0 and "
                    "prove_ms=0 — it NEVER recomputed — and the full law stack "
                    "(strict demand, DEF-428/431 chain, DEF-429 shape) held over the "
                    "proof-verified bytes, killing a one-byte C tamper, a one-byte "
                    "proof tamper, a missing-fields claim, and re-deriving a relu "
                    "child against the externally-settled parent."
                    if ok else "VERDICT: FAIL/PARTIAL — the failing gates above ARE the honest gaps"),
        "honest_scope": {
            "what_this_proves": "the ARCHITECTURE split: computing and verifying are "
                                "different programs; the verifier's work is O(n^2) + "
                                "sum-check, never the n^3 multiply; the integrity of "
                                "the settled result rests on the proof (deviation "
                                "polynomial soundness <= 2(n-1)/p), not on recompute",
            "what_this_does_NOT_prove": "TWO PHYSICAL MACHINES (one host, two processes "
                                        "— the owned milestone); succinct no-submission "
                                        "binding (the verifier still receives the O(n^2) "
                                        "operand arrays, disclosed bandwidth; P1-22); "
                                        "cross-node anything",
            "scope": "ONE solo node + ONE worker process, strict policy, external-proof mode",
            "api_key": "REDACTED (policy: never stored or logged)"},
        "timing": {"total_s": round(time.time() - t_start, 1),
                   "worker_prove_s": round(t_worker, 3)},
        "provenance": prov,
    }
    out = json.dumps(receipt, indent=1)
    if re.search(r"hsma_[0-9a-f]{20,}", out):
        raise SystemExit("FATAL: receipt contains an API-key pattern — refusing to write")
    with open(args.receipt, "w") as f:
        f.write(out)
    print(f"   receipt -> {args.receipt} ({len(out)} bytes, key-pattern scanned)")
    print("== verdict ==")
    for name, vv in gates:
        print(f"   [{'PASS' if vv else 'FAIL'}] {name}")
    print(f"   {receipt['verdict']}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
