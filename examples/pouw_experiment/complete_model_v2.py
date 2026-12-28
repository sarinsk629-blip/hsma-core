#!/usr/bin/env python3
"""
HSMA :: complete_model_v2.py - the COMPLETE MODEL with NODE-ENFORCED graph
integrity (P13; the external review's P13 milestone directive, executed:

  1. "Make the node itself enforce that layer-2 inputs are derived from the
     verified layer-1 outputs"  -> DEF-428: EVERY layer-2 claim now declares
     chain_b_parent = the layer-1 claim's v1 content identity + chain_b_op =
     "relu"; the NODE re-derives the edge against its verified-artifact
     commitment registry (written at the parent's settlement from the
     verifier-held recomputed C) and REJECTS a broken edge at the door
     (400, no work id) and at settlement (0, CHAIN_BROKEN). The P12 receipt's
     honest boundary ("the chain equality is pinned client-side") is CLOSED.
  2. "Remove artificial zero-padding reward inflation through variable-shape
     claims" -> DEF-429: every layer-2 claim declares rows_m=10; the node
     verifies rows [10, 65) of the readout weights are EXACTLY zero and the
     settlement pays the SEMANTIC 10x65x65 = 42,250 MACs — not the padded
     274,625. The receipt shows the honest credit, per claim, from the log.
  3. The CHAIN-ISOLATION PROBE (the new evidence): a FORGED layer-2 input is
     registered as its own dataset D_forged (registration succeeds — it is
     Sybil-open BY DESIGN) so the P2 provenance law PASSES for it; the claim
     then fails ONLY because of the chain law (400 naming chain_b) — proof
     that the chain enforcement is strictly stronger than provenance.

The model, the training law, the claim shapes and the client mirrors are
IMPORTED from the P12/P11 experiments (ONE law, not copies).

Gates (FAIL-CLOSED — the printed PASS requires ALL):
  G1  every layer-1 claim node-VERIFIED, 4225/4225 mirror + pre-activation
      linkage (unchanged from P12)
  G2  every layer-2 claim node-VERIFIED, 4225/4225 mirror
  G3  every layer-2 claim ACCEPTED with a declared relu chain edge — the
      NODE derived b2 == relu(verified C1) at admission AND settlement
  G4  every layer-2 input == relu(the NODE-verified layer-1 output),
      byte-exact (the client mirror agrees with the node's derivation)
  G5  logits elementwise-exact vs the integer oracle; label match recorded
  G6  the tampered layer-2 input was a hard 400 (P2 law)
  G7  THE CHAIN-ISOLATION PROBE: provenance-valid but chain-broken input
      REJECTED 400 naming chain_b (the chain law is stronger than provenance)
  G8  the duplicate probe was 409 with the v2 identity matching the mirror
  G9  the pool receipt passes; demand counters match; the SHAPE receipt
      shows semantic_claims == claims and semantic_macs == claims x 42,250;
      the log shows L2 settled exactly 42,250 and L1 exactly 274,625.

Honest scope: ONE solo node, strict demand policy, exact shape law; the
softmax/attention legs are NOT here (separate experiment); quantized-model
accuracy is LOCAL model context.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import time

sys.path.insert(0, __file__.rsplit("/", 1)[0] or ".")
# ONE training law, ONE client law, ONE mirror law — imported, not copied
from hsma_inference_settlement_experiment import (
    Node, build_model_full, mat_to_hex, hex_to_mat,
    independent_gemm_modp, signed, poll_result)
from p12_demand_experiment import model_cid_py, batch_cid_py, dataset_cid_py, cid_v2_py
from complete_model_experiment import relu_field, quantize_readout, N, BATCH_STRIDE, READOUT_ROWS
import provenance  # CA-R404: the receipt provenance law

FULL = N ** 3                      # 274,625 MACs per full-shape claim
SEMANTIC_L2 = READOUT_ROWS * N * N  # 42,250 real MACs in the readout layer


def le32(v):
    return v.to_bytes(4, "little")


def content_cid_py(n, ic_digest_bytes):
    """the v1 content identity mirror (usefulwork.hpp content_identity)."""
    return hashlib.sha256(b"HSMA/POUW/WORK-CONTENT/v1" + le32(n) + ic_digest_bytes).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", default="http://localhost:32233")
    ap.add_argument("--node-log", default="node.log")
    ap.add_argument("--claims", type=int, default=10)
    ap.add_argument("--receipt", default="receipt_complete_model_v2.json")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--node-bin", default="",
                    help="path to the epoch_node binary (recorded in the receipt's provenance block)")
    ap.add_argument("--node-cmd", default="",
                    help="the node boot command (recorded verbatim in the provenance block)")
    ap.add_argument("--build-type", default="MinSizeRel",
                    help="the CMAKE_BUILD_TYPE the node binary was built with")
    args = ap.parse_args()
    n = N

    print("== [1/7] training the COMPLETE model (ONE law, imported) ==")
    t_start = time.time()
    W1q, maxabs1, acc_float, acc_quant1, Xte65, yte, W2 = build_model_full()
    W2q, W2q65, maxabs2 = quantize_readout(W2)
    H_all = Xte65 @ W1q.T.astype(float)
    A_all = __import__("numpy").maximum(H_all, 0.0)
    logits_q_full = A_all @ W2q.T.astype(float)
    acc_full_quant = float((logits_q_full.argmax(1) == yte).mean())
    print(f"   float {acc_float:.4f} | int8 full model {acc_full_quant:.4f} (LOCAL CONTEXT ONLY)")

    a1_hex = mat_to_hex(W1q)
    a2_hex = mat_to_hex(W2q65)
    a1_raw = bytes.fromhex(a1_hex)
    a2_raw = bytes.fromhex(a2_hex)
    a1_mat = hex_to_mat(a1_hex, N)
    a2_mat = hex_to_mat(a2_hex, N)

    windows = []
    import numpy as np
    for c in range(args.claims):
        s = c * BATCH_STRIDE
        Xb_c = Xte65[s:s + N]
        XbT = Xb_c.T
        C1_int = W1q @ XbT
        A_int = np.maximum(C1_int, 0)
        C2_int = W2q65 @ A_int
        windows.append({"idx": c, "start": s, "b1_hex": mat_to_hex(XbT),
                        "C1_int": C1_int, "A_int": A_int, "C2_int": C2_int,
                        "labels": yte[s:s + N]})
    print(f"   {args.claims} DISTINCT test windows; oracles built")

    print("== [2/7] node handshake — strict + EXACT shape law required ==")
    node = Node(args.node)
    node.api_key()
    st = node.get("/api")
    print(f"   epoch {st['epoch']} | demand_policy: {st.get('demand_policy')} "
          f"| shape_law: {st.get('shape_law')}")
    if st.get("demand_policy") != "strict":
        raise SystemExit("FATAL: start the node with --demand-policy strict")
    if st.get("shape_law") != "exact":
        raise SystemExit("FATAL: start the node with --shape-law exact "
                         "(this receipt measures the DEF-429 semantic credit)")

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

    reg1 = reg_retry("/register_model", json.dumps({"n": N, "weights": a1_hex}))
    reg2 = reg_retry("/register_model", json.dumps({"n": N, "weights": a2_hex}))
    mcid1, mcid2 = reg1.get("model_cid", ""), reg2.get("model_cid", "")
    m_ok = (mcid1 == model_cid_py(N, a1_raw)) and (mcid2 == model_cid_py(N, a2_raw))
    print(f"   M1 {mcid1[:16]}... M2 {mcid2[:16]}... mirror={m_ok}")
    if not m_ok:
        raise SystemExit("FATAL: model_cid mirror mismatch")

    print("== [3/7] dataset D1 registration (REAL test-image batches) ==")
    d1_batches = [w["b1_hex"] for w in windows]
    regd1 = reg_retry("/register_dataset", json.dumps({"n": N, "batches": d1_batches}))
    dcid1 = regd1.get("dataset_cid", "")
    if dcid1 != dataset_cid_py(N, [batch_cid_py(bytes.fromhex(b)) for b in d1_batches]):
        raise SystemExit("FATAL: D1 mirror mismatch")

    print("== [4/7] LAYER-1 claims (full shape, provenanced) ==")
    l1 = []
    for w in windows:
        ic1 = hashlib.sha256(a1_raw + bytes.fromhex(w["b1_hex"])).digest()
        body = json.dumps({"n": N, "a": a1_hex, "b": w["b1_hex"],
                           "model_cid": mcid1, "dataset_cid": dcid1,
                           "batch_index": w["idx"]})
        st_http, rbody = submit_retry(body, f"L1[{w['idx']}]")
        rj = json.loads(rbody)
        rec = {"idx": w["idx"], "http": st_http, "work_id": rj.get("work_id"),
               "class": rj.get("demand_class"),
               "cid_v1": content_cid_py(N, ic1),
               "cid_v2": cid_v2_py(N, ic1.hex(), mcid1)}
        l1.append(rec)
        print(f"   L1[{w['idx']:2d}] -> work {rec['work_id']} ({st_http})")
        time.sleep(7.2)

    print("== [5/7] deriving activations from the NODE-VERIFIED outputs ==")
    chain = []
    for rec in l1:
        res, _ = poll_result(node, rec["work_id"], timeout_s=900)
        node_ok = res.get("verified") is True and res.get("status") == "DONE"
        c1_node = hex_to_mat(res["result"], N) if node_ok else None
        w = windows[rec["idx"]]
        b1_mat = hex_to_mat(w["b1_hex"], N)
        cref = independent_gemm_modp(a1_mat, b1_mat, N)
        mirror = sum(1 for i in range(N) for j in range(N)
                     if c1_node[i][j] == cref[i][j]) if node_ok else 0
        linkage = all(signed(c1_node[i][j]) == int(w["C1_int"][i][j])
                      for i in range(N) for j in range(N)) if node_ok else False
        b2_hex = relu_field(c1_node)                # FROM THE VERIFIED ARTIFACT
        b2_py = relu_field(cref)
        rec.update({"verified": node_ok, "mirror": f"{mirror}/{N*N}",
                    "linkage": linkage, "chain_exact": (b2_hex == b2_py),
                    "b2_hex": b2_hex})
        chain.append(rec)
        print(f"   L1[{rec['idx']:2d}] verified={node_ok} mirror={mirror}/{N*N} "
              f"linkage={linkage} chain-exact={rec['chain_exact']}")

    print("== [6/7] LAYER-2 claims — CHAIN-ENFORCED + SEMANTIC (rows_m=10) ==")
    d2_batches = [r["b2_hex"] for r in chain]
    regd2 = reg_retry("/register_dataset", json.dumps({"n": N, "batches": d2_batches}))
    dcid2 = regd2.get("dataset_cid", "")
    if dcid2 != dataset_cid_py(N, [batch_cid_py(bytes.fromhex(b)) for b in d2_batches]):
        raise SystemExit("FATAL: D2 mirror mismatch")

    l2 = []
    for rec, w in zip(chain, windows):
        ic2 = hashlib.sha256(a2_raw + bytes.fromhex(rec["b2_hex"])).digest()
        body = json.dumps({"n": N, "a": a2_hex, "b": rec["b2_hex"],
                           "model_cid": mcid2, "dataset_cid": dcid2,
                           "batch_index": rec["idx"],
                           "rows_m": READOUT_ROWS,
                           "chain_b_parent": rec["cid_v1"],
                           "chain_b_op": "relu"})
        st_http, rbody = submit_retry(body, f"L2[{rec['idx']}]")
        rj = json.loads(rbody)
        l2.append({"idx": rec["idx"], "http": st_http,
                   "work_id": rj.get("work_id"), "class": rj.get("demand_class"),
                   "rows_m": rj.get("rows_m"), "semantic_macs": rj.get("semantic_macs"),
                   "edges": rj.get("chain_edges"),
                   "ic2": ic2.hex(), "cid_v2": cid_v2_py(N, ic2.hex(), mcid2)})
        print(f"   L2[{rec['idx']:2d}] -> work {l2[-1]['work_id']} rows_m={l2[-1]['rows_m']} "
              f"semantic={l2[-1]['semantic_macs']} ({st_http})")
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
        print(f"   L2[{rec['idx']:2d}] verified={node_ok} mirror={mirror2}/{N*N} "
              f"logits-exact={logits_ok} label-match={match}/{N}")

    print("== [7/7] the probes: tamper / CHAIN-ISOLATION / duplicate / wrong-model ==")
    time.sleep(6.5)
    # P-a: ONE byte of the layer-2 input flipped, claiming D2 idx 0 -> the P2
    #      law must hard-400 it (tampered bytes are NOT the committed batch)
    tam = bytearray(bytes.fromhex(chain[0]["b2_hex"]))
    tam[3 * 32 + 7] ^= 1
    st_http, _ = node.post_raw("/submit_gemm", json.dumps(
        {"n": N, "a": a2_hex, "b": tam.hex(),
         "model_cid": mcid2, "dataset_cid": dcid2, "batch_index": 0}))
    probe_tamper = {"http_status": st_http,
                    "verdict": "REJECTED 400, no work id consumed" if st_http == 400
                               else f"NOT REJECTED ({st_http}) — FAIL"}
    print(f"   P-a tampered layer-2 input -> {probe_tamper['verdict']}")
    time.sleep(6.5)
    # P-b THE CHAIN-ISOLATION PROBE: the tampered bytes registered as their OWN
    #      dataset (Sybil-open registration BY DESIGN) -> provenance PASSES;
    #      the claim must fail ONLY on the declared chain edge (chain_b named)
    d_forge = json.dumps({"n": N, "batches": [bytes(tam).hex()]})
    regdf = reg_retry("/register_dataset", d_forge)
    dcidf = regdf.get("dataset_cid", "")
    st_http, body = node.post_raw("/submit_gemm", json.dumps(
        {"n": N, "a": a2_hex, "b": bytes(tam).hex(),
         "model_cid": mcid2, "dataset_cid": dcidf, "batch_index": 0,
         "chain_b_parent": chain[0]["cid_v1"], "chain_b_op": "relu"}))
    pj = json.loads(body)
    probe_chain_iso = {"http_status": st_http,
                       "error": pj.get("error"),
                       "names_chain_b": "chain_b" in (pj.get("error") or ""),
                       "verdict": ("REJECTED 400 BY THE CHAIN LAW (provenance was VALID "
                                   "for D_forged) — the chain enforcement is strictly "
                                   "stronger than the P2 provenance law"
                                   if st_http == 400 and "chain_b" in (pj.get("error") or "")
                                   else f"NOT REJECTED CORRECTLY ({st_http}) — FAIL")}
    print(f"   P-b chain-isolation -> {probe_chain_iso['verdict']}")
    time.sleep(6.5)
    # P-c: duplicate of L1[0] exact bytes + same paperwork -> 409, v2 mirror
    st_http, body = submit_retry(json.dumps(
        {"n": N, "a": a1_hex, "b": windows[0]["b1_hex"],
         "model_cid": mcid1, "dataset_cid": dcid1, "batch_index": 0}), "dup probe")
    pj = json.loads(body)
    probe_dup = {"http_status": st_http, "error": pj.get("error"),
                 "v2_matches_mirror": pj.get("content_identity_v2") == chain[0]["cid_v2"]}
    print(f"   P-c duplicate L1[0] -> HTTP {st_http} "
          f"(v2 mirror match: {probe_dup['v2_matches_mirror']})")
    time.sleep(6.5)
    # P-d: the readout GEMM under the HIDDEN model's paperwork -> 400 fail-closed
    st_http, _ = node.post_raw("/submit_gemm", json.dumps(
        {"n": N, "a": a2_hex, "b": chain[0]["b2_hex"],
         "model_cid": mcid1, "dataset_cid": dcid2, "batch_index": 0}))
    probe_wrong = {"http_status": st_http,
                   "verdict": f"REJECTED {st_http} (fail-closed)" if st_http == 400
                              else f"NOT REJECTED ({st_http}) — FAIL"}
    print(f"   P-d readout under hidden-model paperwork -> {probe_wrong['verdict']}")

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
    shape = (pool_receipt or {}).get("shape", {})
    chainv = (pool_receipt or {}).get("chain", {})
    proofm = (pool_receipt or {}).get("proof_metrics", {})
    l1_settled = [settles.get(int(r["work_id"]), 0) for r in chain]
    l2_settled = [settles.get(int(r["work_id"]), 0) for r in l2]

    try:
        commit = subprocess.run(["git", "rev-parse", "--short=12", "HEAD"],
                                cwd=args.repo, capture_output=True, text=True,
                                timeout=10).stdout.strip()
    except Exception:
        commit = "unknown"

    g1 = all(r["verified"] and r["mirror"] == f"{N*N}/{N*N}" and r["linkage"] for r in chain)
    g2 = all(r["verified"] and r["mirror"] == f"{N*N}/{N*N}" for r in l2)
    g3 = all(r["http"] == 200 and r["edges"] and "relu" in json.dumps(r["edges"]) for r in l2)
    g4 = all(r["chain_exact"] for r in chain)
    g5 = all(r["logits_exact"] for r in logits_report)
    g6 = probe_tamper["http_status"] == 400
    g7 = probe_chain_iso["http_status"] == 400 and probe_chain_iso["names_chain_b"]
    g8 = probe_dup["http_status"] == 409 and probe_dup["v2_matches_mirror"]
    g9 = (pr.get("pass") is True) \
        and (dem.get("settled_provenanced") == total_expected) \
        and (shape.get("semantic_claims") == args.claims) \
        and (shape.get("semantic_macs") == args.claims * SEMANTIC_L2) \
        and all(m == FULL for m in l1_settled) \
        and all(m == SEMANTIC_L2 for m in l2_settled) \
        and (chainv.get("zero_broken") == 0) \
        and (chainv.get("edges_settled", 0) >= args.claims)
    gates = [("G1 layer-1 claims verified 4225/4225 + pre-activation linkage", g1),
             ("G2 layer-2 claims verified 4225/4225", g2),
             ("G3 every layer-2 claim NODE-ENFORCED via a declared relu chain edge", g3),
             ("G4 every layer-2 input == relu(node-verified layer-1 output), client mirror agrees", g4),
             ("G5 logits elementwise-exact vs the integer oracle", g5),
             ("G6 tampered layer-2 input was a hard 400 (P2 law)", g6),
             ("G7 CHAIN-ISOLATION: provenance-valid + chain-broken = 400 chain_b (DEF-428 > P2)", g7),
             ("G8 duplicate 409 with v2 mirror match", g8),
             ("G9 pool passes; SEMANTIC settlement exact (L2 42,250 x claims, L1 274,625 each)", g9)]
    ok = all(v for _, v in gates)
    # CA-R404 (P14): bind the receipt to the EXACT source that produced it
    prov = provenance.collect(repo=args.repo, node_bin=args.node_bin,
                              build_type=args.build_type, node_cmd=args.node_cmd,
                              experiment_cmd=" ".join(sys.argv))
    provenance.guard(prov)
    receipt = {
        "experiment": "hsma_p13_complete_model_v2",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "node": args.node, "software_commit": commit,
        "policy": "strict (--demand-policy strict) + EXACT (--shape-law exact; DEF-429)",
        "milestone": "P13: node-enforced graph integrity (DEF-428) + semantic credit (DEF-429)",
        "model": {
            "training_law": "IMPORTED from hsma_inference_settlement_experiment.py build_model_full",
            "architecture": "dense 65->65 (bias folded) -> relu -> dense readout 65->10, "
                            "zero-padded into the 65x65 claim shape, rows_m=10 declared",
            "float_test_acc_full": acc_float,
            "int8_FULL_model_test_acc": acc_full_quant,
            "context_only": "LOCAL model context; the PoUW verification is exact field arithmetic",
            "model_cid_hidden": mcid1, "model_cid_readout": mcid2},
        "datasets": {"D1_real_batches": {"dataset_cid": dcid1},
                     "D2_derived_activations": {"dataset_cid": dcid2,
                                                "content": "relu(layer-1 NODE-VERIFIED outputs); "
                                                           "NOW also node-enforced via the chain law"}},
        "layer1_claims": [{"idx": r["idx"], "work_id": r["work_id"], "verified": r["verified"],
                           "mirror": r["mirror"], "linkage": r["linkage"],
                           "chain_exact": r["chain_exact"], "cid_v1": r["cid_v1"],
                           "macs_settled": m} for r, m in zip(chain, l1_settled)],
        "layer2_claims": [{"idx": r["idx"], "work_id": r["work_id"], "verified": r["verified"],
                           "mirror": r["mirror"], "rows_m": r["rows_m"],
                           "semantic_macs_declared": r["semantic_macs"],
                           "chain_edge": r["edges"],
                           "macs_settled": m} for r, m in zip(l2, l2_settled)],
        "logits_report": logits_report,
        "mac_accounting": {
            "layer1_settled_total": sum(l1_settled),
            "layer2_settled_total": sum(l2_settled),
            "layer2_semantic_macs_per_claim": SEMANTIC_L2,
            "layer2_padded_shape_macs_per_claim": FULL,
            "note": "DEF-429: the readout now settles its SEMANTIC 42,250 MACs "
                    "(rows_m=10, zero rows verified by the node) — the padded 274,625 "
                    "inflation is GONE from the settlement"},
        "chain_law": {
            "def": "DEF-428: node-enforced verified-artifact chain edges",
            "parent_key": "the layer-1 claim's v1 content identity",
            "op": "relu", "side": "b",
            "enforcement": "the node derived b2 == relu(verified C1) at ADMISSION (a broken "
                           "edge is a 400, no work id consumed) and RE-DERIVED it at "
                           "SETTLEMENT from the verifier-held bytes",
            "pool_receipt_counters": chainv},
        "probes": {"tamper": probe_tamper,
                   "chain_isolation": probe_chain_iso,
                   "duplicate": probe_dup,
                   "wrong_model_paperwork": probe_wrong},
        "proof_metrics_last_claim": proofm,
        "pool_receipt": {"pool": pr, "demand": dem, "shape": shape},
        "gates": [{"gate": g[0], "pass": g[1]} for g in gates],
        "verdict": ("P13 COMPLETE: the two-layer model rides the claim path with "
                    "NODE-ENFORCED graph integrity (every layer-2 input re-derived by the "
                    "node from its verified layer-1 output — the chain-isolation probe "
                    "proves the law is stronger than provenance) and SEMANTIC settlement "
                    "(the readout's real 42,250 MACs, the padded inflation removed)."
                    if ok else "VERDICT: FAIL/PARTIAL — the failing gates above ARE the honest gaps"),
        "honest_scope": {
            "what_this_proves": "node-side enforcement of the inter-layer derivation for the "
                                "three committed ops (identity/relu/transpose); honest semantic "
                                "MAC settlement; the chain law is strictly stronger than the "
                                "P2 provenance law (measured by the isolation probe)",
            "what_this_does_NOT_prove": "cross-node chain commitments (node-LOCAL registry — "
                                        "restart T2 / cross-node T3 unchanged until 5.1-5.4); "
                                        "softmax/LayerNorm node-side re-derivation (the "
                                        "certified-table path is future work); P3 authenticated "
                                        "demand; two physical machines",
            "scope": "ONE solo node, strict policy + exact shape law",
            "api_key": "REDACTED (policy: never stored or logged)"},
        "timing": {"total_s": round(time.time() - t_start, 1)},
    }
    receipt["provenance"] = prov   # CA-R404: the block rides the receipt itself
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
