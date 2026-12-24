#!/usr/bin/env python3
"""
HSMA :: complete_model_experiment.py - the COMPLETE TWO-LAYER MODEL through PoUW
(P12; the external review's directive: "Prove one complete small model first...
Prove the whole computation, not just isolated matrix multiplications").

The first genuine-inference experiment (30 claims) submitted the hidden layer
only and said so honestly: "readout layer not submitted". THIS experiment
closes that gap — the model's ENTIRE forward pass rides the claim path:

  claim L1_i :  a = W1q (int8 hidden layer), b = X_i^T (REAL test images)
                -> C1 = layer-1 pre-activations, node-VERIFIED (strict policy,
                registered model M1 + dataset D1 of real batches)
  derive     :  A_i = max(0, C1_i) elementwise — EXACT, because integer pixels
                x int8 weights are exact integer pre-activations in F_p (no
                re-quantization). A_i is taken from the NODE-VERIFIED result
                matrix (not the client's prediction — the client prediction is
                asserted equal to it as well).
  claim L2_i :  a = W2q65 (the int8 readout layer, zero-padded into the 65x65
                claim shape), b = A_i  -> C2 = logits, node-VERIFIED (model M2,
                DERIVED dataset D2), checked elementwise against the
                pure-Python integer oracle AND argmax-checked against labels.

THE CHAIN LAW: layer-2's input is the VERIFIED layer-1 output. The P2 dataset
law enforces the layer-2 input identity (a tampered layer-2 input is a hard
400 — probed LIVE); the chain EQUALITY (b2 == relu(node-verified C1)) is
pinned client-side in this receipt. Node-side chain enforcement is the next
protocol milestone (the 5.x fleet path WITH independent protocol review —
docs/PROTOCOL_REVIEW_PACKET.md is the reviewer's entry point).

HONEST MAC ACCOUNTING: the settlement law pays the claimed SHAPE n^3 =
274,625 MACs per claim. The readout layer's SEMANTIC work is 10x65x65 =
42,250 MACs — the 55 zero rows are structural padding inside the square
claim shape. The receipt carries BOTH numbers. A variable-shape claim type
is the next protocol step, not a silent rounding.

Gates (FAIL-CLOSED — the printed PASS requires ALL):
  G1 every layer-1 claim node-VERIFIED with a 4225/4225 pure-Python mirror
     match AND pre-activation linkage to the trained model
  G2 every layer-2 claim node-VERIFIED with a 4225/4225 mirror match
  G3 every layer-2 input == relu(the NODE-verified layer-1 output), byte-exact
  G4 every layer-2 result: logits rows == integer oracle rows; per-window
     label match recorded; clean quantized full-model test accuracy recorded
  G5 the tampered layer-2 input was a hard 400 (P2 provenance law, no work id)
  G6 the duplicate probe was 409 with the v2 identity matching the mirror
  G7 the pool receipt exists AND passes; demand counters match the law
     (settled_provenanced == 2 x claims)

Honest scope: ONE solo node, strict demand policy; quantized-model accuracy
is LOCAL model context (the PoUW verification is exact field arithmetic).
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

import numpy as np

sys.path.insert(0, __file__.rsplit("/", 1)[0] or ".")
# ONE training law, ONE client law, ONE mirror law — imported, not copied
from hsma_inference_settlement_experiment import (
    P, Node, build_model_full, mat_to_hex, hex_to_mat,
    independent_gemm_modp, signed, poll_result)
from p12_demand_experiment import model_cid_py, batch_cid_py, dataset_cid_py, cid_v2_py

N = 65
BATCH_STRIDE = 7
READOUT_ROWS = 10          # the semantic readout: 10 digits
FULL = N ** 3              # 274,625 MACs per settled claim shape
SEMANTIC_L2 = READOUT_ROWS * N * N  # 42,250 real MACs in the readout layer


def relu_field(cmat):
    """elementwise ReLU over SIGNED field elements -> canonical encodings."""
    out = []
    for row in cmat:
        for v in row:
            s = signed(v)
            out.append((s if s > 0 else 0).to_bytes(32, "little").hex())
    return "".join(out)


def quantize_readout(W2):
    """int8 symmetric quantization of the readout layer (the same law that
    quantized W1 in the 30-claim experiment), zero-padded into the 65x65
    claim shape: rows 0..9 are the digits, rows 10..64 are structural."""
    maxabs2 = float(np.abs(W2).max())
    W2q = np.clip(np.round(W2 / maxabs2 * 127), -127, 127).astype(np.int64)
    W2q65 = np.vstack([W2q, np.zeros((N - READOUT_ROWS, N), dtype=np.int64)])
    return W2q, W2q65, maxabs2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", default="http://localhost:32233")
    ap.add_argument("--node-log", default="node.log")
    ap.add_argument("--claims", type=int, default=10,
                    help="inference batches (10 = one full epoch fold per layer set)")
    ap.add_argument("--receipt", default="receipt_complete_model.json")
    ap.add_argument("--repo", default=".")
    args = ap.parse_args()
    n = N

    print("== [1/7] training the COMPLETE model (ONE law, imported: both layers) ==")
    t_start = time.time()
    W1q, maxabs1, acc_float, acc_quant1, Xte65, yte, W2 = build_model_full()
    W2q, W2q65, maxabs2 = quantize_readout(W2)
    # the CLEAN quantized FULL-model metric (all 450 test samples, no windows)
    H_all = Xte65 @ W1q.T.astype(np.float64)
    A_all = np.maximum(H_all, 0.0)
    logits_q_full = A_all @ W2q.T.astype(np.float64)
    acc_full_quant = float((logits_q_full.argmax(1) == yte).mean())
    print(f"   float model test-acc {acc_float:.4f} | int8-hidden forward {acc_quant1:.4f}"
          f" | FULL int8 model (hidden+readout) {acc_full_quant:.4f}  (LOCAL CONTEXT ONLY)")
    print(f"   W1q maxabs {maxabs1:.6f} | W2q maxabs {maxabs2:.6f} "
          f"| readout padding rows {N - READOUT_ROWS} (structural)")

    a1_hex = mat_to_hex(W1q)
    a1_raw = bytes.fromhex(a1_hex)
    a2_hex = mat_to_hex(W2q65)
    a2_raw = bytes.fromhex(a2_hex)
    a1_mat = hex_to_mat(a1_hex, N)
    a2_mat = hex_to_mat(a2_hex, N)

    # the oracle logits for every window (pure numpy, integer law)
    windows = []
    for c in range(args.claims):
        s = c * BATCH_STRIDE
        Xb_c = Xte65[s:s + N]                      # n x 65 REAL test images + bias
        XbT = Xb_c.T
        C1_int = W1q @ XbT                         # integer pre-activations (hidden x sample)
        A_int = np.maximum(C1_int, 0)              # exact integer activations
        C2_int = W2q65 @ A_int                     # integer logits (out-padded x sample)
        windows.append({"idx": c, "start": s, "XbT": XbT,
                        "b1_hex": mat_to_hex(XbT), "C1_int": C1_int,
                        "A_int": A_int, "C2_int": C2_int,
                        "labels": yte[s:s + N]})
    print(f"   {args.claims} DISTINCT test windows (stride {BATCH_STRIDE}); "
          f"oracles built (numpy integer law)")

    print("== [2/7] node handshake + P1 registration (BOTH layers as models) ==")
    node = Node(args.node)
    node.api_key()
    st = node.get("/api")
    print(f"   epoch {st['epoch']} | demand_policy: {st.get('demand_policy')}")
    if st.get("demand_policy") != "strict":
        raise SystemExit("FATAL: the node is NOT in strict mode — start it with "
                         "--demand-policy strict (this receipt is meaningless otherwise)")
    reg1 = json.loads(node.post_raw("/register_model",
                                    json.dumps({"n": N, "weights": a1_hex}))[1])
    mcid1 = reg1.get("model_cid", "")
    reg2 = json.loads(node.post_raw("/register_model",
                                    json.dumps({"n": N, "weights": a2_hex}))[1])
    mcid2 = reg2.get("model_cid", "")
    m1_ok = mcid1 == model_cid_py(N, a1_raw)
    m2_ok = mcid2 == model_cid_py(N, a2_raw)
    print(f"   M1 (hidden)  {mcid1[:20]}... mirror={m1_ok}")
    print(f"   M2 (readout) {mcid2[:20]}... mirror={m2_ok}")
    if not (m1_ok and m2_ok):
        raise SystemExit("FATAL: model_cid mirror mismatch")

    print("== [3/7] P2 dataset D1 registration (REAL test-image batches) ==")
    d1_batches = [w["b1_hex"] for w in windows]
    regd1 = json.loads(node.post_raw("/register_dataset",
                                     json.dumps({"n": N, "batches": d1_batches}))[1])
    dcid1 = regd1.get("dataset_cid", "")
    d1_ok = dcid1 == dataset_cid_py(N, [batch_cid_py(bytes.fromhex(b)) for b in d1_batches])
    print(f"   D1 {dcid1[:20]}... mirror={d1_ok} batches={len(d1_batches)}")
    if not d1_ok:
        raise SystemExit("FATAL: dataset_cid mirror mismatch")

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

    print("== [4/7] LAYER-1 claims (provenanced, strict) — verified + linked ==")
    l1 = []
    for w in windows:
        ic1 = hashlib.sha256(a1_raw + bytes.fromhex(w["b1_hex"])).hexdigest()
        body = json.dumps({"n": N, "a": a1_hex, "b": w["b1_hex"],
                           "model_cid": mcid1, "dataset_cid": dcid1,
                           "batch_index": w["idx"]})
        st_http, rbody = submit_retry(body, f"L1[{w['idx']}]")
        rj = json.loads(rbody)
        rec = {"idx": w["idx"], "http": st_http, "work_id": rj.get("work_id"),
               "class": rj.get("demand_class"), "ic": ic1,
               "cid_v2": cid_v2_py(N, ic1, mcid1)}
        l1.append(rec)
        print(f"   L1[{w['idx']:2d}] -> work {rec['work_id']} class={rec['class']} ({st_http})")
        time.sleep(7.2)

    # wait for EVERY layer-1 result; the CHAIN derives from the NODE-VERIFIED C
    print("== [5/7] deriving the activations from the NODE-VERIFIED outputs ==")
    chain = []
    for rec in l1:
        res, _ = poll_result(node, rec["work_id"], timeout_s=900)
        node_ok = res.get("verified") is True and res.get("status") == "DONE"
        c1_node = hex_to_mat(res["result"], N) if node_ok else None
        # mirror + linkage + chain all in one pass
        w = windows[rec["idx"]]
        b1_mat = hex_to_mat(w["b1_hex"], N)
        cref = independent_gemm_modp(a1_mat, b1_mat, N)
        mirror = sum(1 for i in range(N) for j in range(N)
                     if c1_node[i][j] == cref[i][j]) if node_ok else 0
        linkage = all(signed(c1_node[i][j]) == int(w["C1_int"][i][j])
                      for i in range(N) for j in range(N)) if node_ok else False
        a2_hex_i = relu_field(c1_node)             # FROM THE VERIFIED ARTIFACT
        a2_py = relu_field(cref)                   # from the pure-Python oracle
        chain_eq = (a2_hex_i == a2_py)
        rec.update({"verified": node_ok, "mirror": f"{mirror}/{N*N}",
                    "linkage": linkage, "chain_exact": chain_eq,
                    "b2_hex": a2_hex_i})
        chain.append(rec)
        print(f"   L1[{rec['idx']:2d}] verified={node_ok} mirror={mirror}/{N*N} "
              f"linkage={linkage} chain-exact={chain_eq}")

    print("== [6/7] LAYER-2 claims (readout through the P2 law) ==")
    d2_batches = [r["b2_hex"] for r in chain]
    regd2 = json.loads(node.post_raw("/register_dataset",
                                     json.dumps({"n": N, "batches": d2_batches}))[1])
    dcid2 = regd2.get("dataset_cid", "")
    d2_ok = dcid2 == dataset_cid_py(N, [batch_cid_py(bytes.fromhex(b)) for b in d2_batches])
    print(f"   D2 (derived activations) {dcid2[:20]}... mirror={d2_ok}")
    if not d2_ok:
        raise SystemExit("FATAL: D2 mirror mismatch")

    l2 = []
    for rec, w in zip(chain, windows):
        ic2 = hashlib.sha256(a2_raw + bytes.fromhex(rec["b2_hex"])).hexdigest()
        body = json.dumps({"n": N, "a": a2_hex, "b": rec["b2_hex"],
                           "model_cid": mcid2, "dataset_cid": dcid2,
                           "batch_index": rec["idx"]})
        st_http, rbody = submit_retry(body, f"L2[{rec['idx']}]")
        rj = json.loads(rbody)
        l2.append({"idx": rec["idx"], "http": st_http,
                   "work_id": rj.get("work_id"), "class": rj.get("demand_class"),
                   "ic": ic2, "cid_v2": cid_v2_py(N, ic2, mcid2)})
        print(f"   L2[{rec['idx']:2d}] -> work {l2[-1]['work_id']} "
              f"class={l2[-1]['class']} ({st_http})")
        time.sleep(7.2)

    logits_report = []
    for rec, l2r, w in zip(chain, l2, windows):
        res, _ = poll_result(node, l2r["work_id"], timeout_s=900)
        node_ok = res.get("verified") is True and res.get("status") == "DONE"
        c2_node = hex_to_mat(res["result"], N) if node_ok else None
        b2_mat = hex_to_mat(rec["b2_hex"], N)
        cref2 = independent_gemm_modp(a2_mat, b2_mat, N)
        mirror2 = sum(1 for i in range(N) for j in range(N)
                      if c2_node[i][j] == cref2[i][j]) if node_ok else 0
        logits_ok = all(signed(c2_node[i][j]) == int(w["C2_int"][i][j])
                        for i in range(READOUT_ROWS) for j in range(N)) if node_ok else False
        pred = [int(np.argmax([signed(c2_node[i][j]) for i in range(READOUT_ROWS)]))
                for j in range(N)]
        match = sum(1 for j in range(N) if pred[j] == int(w["labels"][j]))
        logits_report.append({"idx": rec["idx"], "verified": node_ok,
                              "mirror": f"{mirror2}/{N*N}", "logits_exact": logits_ok,
                              "label_match": f"{match}/{N}"})
        l2r["verified"] = node_ok
        l2r["mirror"] = f"{mirror2}/{N*N}"
        l2r["logits_exact"] = logits_ok
        print(f"   L2[{rec['idx']:2d}] verified={node_ok} mirror={mirror2}/{N*N} "
              f"logits-exact={logits_ok} label-match={match}/{N}")

    print("== [7/7] the probes: chain tamper / duplicate / wrong-model paperwork ==")
    # P-a: ONE byte of the layer-2 input flipped, claiming D2 idx 0 -> the P2
    #      law must hard-400 it (the tampered chain input is NOT the committed
    #      batch): the provenance law IS the chain-input enforcement today
    tam = bytearray(bytes.fromhex(chain[0]["b2_hex"]))
    tam[3 * 32 + 7] ^= 1
    st_http, body = node.post_raw("/submit_gemm", json.dumps(
        {"n": N, "a": a2_hex, "b": tam.hex(),
         "model_cid": mcid2, "dataset_cid": dcid2, "batch_index": 0}))
    probe_tamper = {"http_status": st_http,
                    "verdict": "REJECTED 400, no work id consumed" if st_http == 400
                               else f"NOT REJECTED ({st_http}) — FAIL"}
    print(f"   P-a tampered layer-2 input -> {probe_tamper['verdict']}")
    time.sleep(6.5)
    # P-b: duplicate of L1[0] exact bytes + same paperwork -> 409, v2 mirror
    st_http, body = submit_retry(json.dumps(
        {"n": N, "a": a1_hex, "b": windows[0]["b1_hex"],
         "model_cid": mcid1, "dataset_cid": dcid1, "batch_index": 0}), "dup probe")
    pj = json.loads(body)
    probe_dup = {"http_status": st_http, "error": pj.get("error"),
                 "v2_matches_mirror":
                     pj.get("content_identity_v2") == chain[0]["cid_v2"]}
    print(f"   P-b duplicate L1[0] -> HTTP {st_http} "
          f"(v2 mirror match: {probe_dup['v2_matches_mirror']})")
    time.sleep(6.5)
    # P-c: the readout GEMM submitted with the HIDDEN model's paperwork —
    #      wrong-model binding must fail closed (400), no work id consumed
    st_http, body = node.post_raw("/submit_gemm", json.dumps(
        {"n": N, "a": a2_hex, "b": chain[0]["b2_hex"],
         "model_cid": mcid1, "dataset_cid": dcid2, "batch_index": 0}))
    probe_wrong = {"http_status": st_http,
                   "verdict": f"REJECTED {st_http} (fail-closed)" if st_http == 400
                              else f"NOT REJECTED ({st_http}) — FAIL"}
    print(f"   P-c readout under hidden-model paperwork -> {probe_wrong['verdict']}")

    # ---- settle chase + pool receipt + log parse
    total_expected = 2 * args.claims
    pool_receipt = None
    for _ in range(600):
        time.sleep(1.0)
        try:
            v = node.get("/verifier")
            d = v.get("demand", {})
            if (d.get("settled_provenanced") or 0) >= total_expected:
                pool_receipt = v
                break
        except Exception:
            pass

    settles, zeros = {}, []
    try:
        with open(args.node_log, "r", errors="replace") as f:
            log_text = f.read()
        if re.search(r"hsma_[0-9a-f]{20,}", log_text):
            raise SystemExit("FATAL: API key in node log read path")
        for line in log_text.splitlines():
            if "[useful] claim work_id" in line:
                m = re.search(r"work_id (\d+) settled (\d+) MACs", line)
                if m:
                    settles[int(m.group(1))] = int(m.group(2))
                elif "settled 0" in line:
                    zeros.append({"work_id": int(re.search(r"work_id (\d+)", line).group(1)),
                                  "reason": line.split(": ", 1)[1].split(" — ")[0].strip()})
    except FileNotFoundError:
        print(f"   WARN: node log {args.node_log} not found (honest zeros)")

    dem = (pool_receipt or {}).get("demand", {})
    pr = (pool_receipt or {}).get("pool", {})
    l1_full = sum(1 for r in chain if settles.get(int(r["work_id"])) == FULL)
    l2_full = sum(1 for r in l2 if settles.get(int(r["work_id"])) == FULL)

    try:
        commit = subprocess.run(["git", "rev-parse", "--short=12", "HEAD"],
                                cwd=args.repo, capture_output=True, text=True,
                                timeout=10).stdout.strip()
    except Exception:
        commit = "unknown"

    g1 = all(r["verified"] and r["mirror"] == f"{N*N}/{N*N}" and r["linkage"] for r in chain)
    g2 = all(r["verified"] and r["mirror"] == f"{N*N}/{N*N}" for r in l2)
    g3 = all(r["chain_exact"] for r in chain)
    g4 = all(r["logits_exact"] for r in logits_report)
    g5 = probe_tamper["http_status"] == 400
    g6 = probe_dup["http_status"] == 409 and probe_dup["v2_matches_mirror"]
    g7 = (pr.get("pass") is True) and (dem.get("settled_provenanced") == total_expected)
    gates = [("G1 layer-1 claims verified 4225/4225 + pre-activation linkage", g1),
             ("G2 layer-2 claims verified 4225/4225", g2),
             ("G3 every layer-2 input == relu(node-verified layer-1 output)", g3),
             ("G4 logits elementwise-exact vs the integer oracle", g4),
             ("G5 tampered layer-2 input was a hard 400 (P2 law)", g5),
             ("G6 duplicate 409 with v2 mirror match", g6),
             ("G7 pool receipt passes; demand counters match (settled_provenanced == 2x claims)", g7)]
    ok = all(v for _, v in gates)
    receipt = {
        "experiment": "hsma_p12_complete_model_v1",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "node": args.node, "software_commit": commit,
        "policy": "strict (--demand-policy strict; DEF-427 P1/P2 demand law)",
        "model": {
            "training_law": "IMPORTED from hsma_inference_settlement_experiment.py "
                            "build_model_full — ONE training law, BOTH layers (not a copy)",
            "architecture": "dense 65->65 (bias folded as feature 65) -> relu -> "
                            "dense readout 65->10, readout zero-padded into the 65x65 claim shape",
            "float_test_acc_full": acc_float,
            "int8_hidden_forward_acc": acc_quant1,
            "int8_FULL_model_test_acc": acc_full_quant,
            "context_only": "LOCAL model context; the PoUW verification is exact field arithmetic",
            "model_cid_hidden": mcid1, "model_cid_readout": mcid2,
            "model_cid_mirror_match": [m1_ok, m2_ok]},
        "datasets": {"D1_real_batches": {"dataset_cid": dcid1, "mirror": d1_ok,
                                          "content": "REAL scikit-learn digits test windows"},
                     "D2_derived_activations": {"dataset_cid": dcid2, "mirror": d2_ok,
                                                "content": "relu(layer-1 NODE-VERIFIED outputs), "
                                                           "byte-exact; registered so the P2 law binds "
                                                           "the layer-2 input identity"}},
        "layer1_claims": [{"idx": r["idx"], "work_id": r["work_id"], "verified": r["verified"],
                           "mirror": r["mirror"], "linkage": r["linkage"],
                           "chain_exact": r["chain_exact"],
                           "macs_settled": settles.get(int(r["work_id"]), 0)} for r in chain],
        "layer2_claims": [{"idx": r["idx"], "work_id": r["work_id"], "verified": r["verified"],
                           "mirror": r["mirror"],
                           "macs_settled": settles.get(int(r["work_id"]), 0)} for r in l2],
        "logits_report": logits_report,
        "mac_accounting": {
            "settled_shape_macs_per_claim": FULL,
            "layer1_settled_total": l1_full * FULL,
            "layer2_settled_total": l2_full * FULL,
            "layer2_semantic_macs_per_claim": SEMANTIC_L2,
            "note": "the settlement law pays the claimed SHAPE n^3; the readout's SEMANTIC "
                    "work is 10x65x65 = 42,250 MACs (55 structural zero rows). Both numbers "
                    "are recorded — a variable-shape claim type is the next protocol step."},
        "probes": {"chain_tamper": probe_tamper, "duplicate": probe_dup,
                   "wrong_model_paperwork": probe_wrong},
        "pool_receipt": {"pool": pr, "demand": dem},
        "gates": [{"gate": g[0], "pass": g[1]} for g in gates],
        "verdict": ("COMPLETE MODEL THROUGH PoUW: both layers' GEMMs node-verified with "
                    "4225/4225 mirror matches, the chain input derived EXACTLY from the "
                    "node-verified layer-1 output, logits elementwise-exact vs the integer "
                    "oracle, and the chain-input tamper rejected by the P2 law — the "
                    "'readout layer not submitted' gap is CLOSED."
                    if ok else "VERDICT: FAIL/PARTIAL — the failing gates above ARE the honest gaps"),
        "honest_scope": {
            "what_this_proves": "the model's FULL two-layer forward pass rides the claim path "
                                "with every linear leg node-verified and the layer-2 input "
                                "bound by the P2 provenance law (tamper = 400)",
            "what_this_does_NOT_prove": "node-side CHAIN enforcement (b2 == relu(C1) is pinned "
                                        "client-side; enforcing it IN the node is the next "
                                        "protocol milestone, gated on independent review — "
                                        "docs/PROTOCOL_REVIEW_PACKET.md); softmax/attention legs "
                                        "(they exist as components + conformance, not on the "
                                        "external claim path); the model is demanded by anyone "
                                        "(P3); cross-node dedup (5.1-5.4); two machines",
            "scope": "ONE solo node, strict policy; quantized accuracy is LOCAL model context",
            "api_key": "REDACTED (policy: never stored or logged)"},
        "timing": {"total_s": round(time.time() - t_start, 1)},
    }
    out = json.dumps(receipt, indent=1)
    if re.search(r"hsma_[0-9a-f]{20,}", out):
        raise SystemExit("FATAL: receipt contains an API-key pattern — refusing to write")
    with open(args.receipt, "w") as f:
        f.write(out)
    print(f"   receipt -> {args.receipt} ({len(out)} bytes, key-pattern scanned)")
    print("== verdict ==")
    for name, v in gates:
        print(f"   [{'PASS' if v else 'FAIL'}] {name}")
    print(f"   {receipt['verdict']}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
