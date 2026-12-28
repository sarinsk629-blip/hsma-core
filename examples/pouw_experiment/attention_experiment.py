#!/usr/bin/env python3
"""
HSMA :: attention_experiment.py - ATTENTION GEMMs through the external claim
path (P13-D; the review's P13 directive: "Put attention, softmax and
LayerNorm through the external claim path, not merely component tests" — this
experiment puts the ATTENTION GEMMs there with NODE-ENFORCED derivation edges
and discloses exactly which hop remains client-pinned).

The computational graph per window w (the 65 feature positions ARE the
tokens; honest mechanism demo, not a quality demo):

  Q_w = W_q x X_w^T    claim: a=W_q (registered model), b=X_w (D_x batch)
  K_w = W_k x X_w^T    claim: a=W_k, b=X_w                    (D_x batch)
  V_w = W_v x X_w^T    claim: a=W_v, b=X_w                    (D_x batch)
  S_w = Q_w^T x K_w    claim: a=transpose(Q_w)  <- chain_a: parent Q_w, op
                          TRANSPOSE (node-enforced)     b=K_w <- chain_b:
                          parent K_w, op IDENTITY (node-enforced)
  softmax             CLIENT-PINNED (the honest residual): Aq_w = round(2^15
                          x softmax(S_w)) computed FROM THE NODE-VERIFIED
                          S_w; the node cannot yet re-derive softmax (the
                          certified-table law is future work) — disclosed,
                          not blurred
  CTX_w = Aq_w x V_w   claim: a=Aq_w (registered DERIVED model), b=V_w <-
                          chain_b: parent V_w, op IDENTITY (node-enforced)

All three linear hops ride the REAL strict claim path (model binding +
dataset provenance + node-verified GEMM + DEF-428 chain edges). The probes
show the chain law catching BOTH sides: a tampered a-side (transpose bytes),
a tampered b-side, an OP-CONFUSION (relu declared where transpose was the
true derivation), and the duplicate gate.

Honest scope (stated in the receipt):
  - W_q/W_k/W_v are int8 QUANTIZED RANDOM PROJECTIONS, not trained heads —
    this receipt proves the PATH, not model quality (no accuracy claim).
  - The softmax hop is client-pinned over the verified S_w (residual #6).
  - One solo node, strict policy; the chain registry is node-local.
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

N = 65
FULL = N ** 3
WINDOWS = 2
SOFT_SCALE = 1 << 15


def quantized_softmax_rows(S_int):
    """the CLIENT-PINNED softmax hop: rows of SIGNED integer scores ->
    round(2^15 x softmax) integers, deterministic."""
    out = np.zeros_like(S_int, dtype=np.int64)
    for i in range(S_int.shape[0]):
        row = S_int[i].astype(np.float64)
        e = np.exp(row - row.max())
        p = e / e.sum()
        out[i] = np.round(p * SOFT_SCALE).astype(np.int64)
    return out


def proj_layer(seed):
    """int8 quantized random projection, 65x65, deterministic (mechanism demo
    — NOT a trained head; disclosed)."""
    rng = np.random.default_rng(seed)
    W = rng.integers(-127, 128, size=(N, N)).astype(np.int64)
    W[N - 1, :] = 0   # row 64 kept zero so the padding law is untouched
    return W


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", default="http://localhost:32233")
    ap.add_argument("--node-log", default="node.log")
    ap.add_argument("--receipt", default="receipt_attention_path.json")
    ap.add_argument("--repo", default=".")
    args = ap.parse_args()
    n = N

    print("== [1/6] the attention graph (quantized projections; mechanism demo) ==")
    t_start = time.time()
    W_q, W_k, W_v = proj_layer(101), proj_layer(202), proj_layer(303)
    aq_hex, ak_hex, av_hex = mat_to_hex(W_q), mat_to_hex(W_k), mat_to_hex(W_v)
    araw_q, araw_k, araw_v = bytes.fromhex(aq_hex), bytes.fromhex(ak_hex), bytes.fromhex(av_hex)
    amats = {"q": hex_to_mat(aq_hex, N), "k": hex_to_mat(ak_hex, N), "v": hex_to_mat(av_hex, N)}

    # the input windows (the SAME real-digits law as the inference receipts:
    # the first WINDOWS x 65 test rows with the bias feature) — imported
    from hsma_inference_settlement_experiment import build_model_full
    _, _, _, _, Xte65, _, _ = build_model_full()
    windows = []
    for c in range(WINDOWS):
        s = c * 7
        Xb = Xte65[s:s + N]
        XbT = Xb.T
        Q_int = W_q @ XbT
        K_int = W_k @ XbT
        V_int = W_v @ XbT
        S_int = Q_int.T @ K_int            # scores between token positions
        Aq_int = quantized_softmax_rows(S_int)
        CTX_int = Aq_int @ V_int
        windows.append({"idx": c, "b_hex": mat_to_hex(XbT),
                        "Q": Q_int, "K": K_int, "V": V_int,
                        "S": S_int, "Aq": Aq_int, "CTX": CTX_int})
    print(f"   {WINDOWS} windows; quantized-softmax law: round(2^15 x softmax), scale {SOFT_SCALE}")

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
    print("== [2/6] node handshake (strict) + the THREE projection models ==")
    node = Node(args.node)
    node.api_key()
    st = node.get("/api")
    if st.get("demand_policy") != "strict":
        raise SystemExit("FATAL: start the node with --demand-policy strict")
    regq = reg_retry("/register_model", json.dumps({"n": N, "weights": aq_hex}))
    regk = reg_retry("/register_model", json.dumps({"n": N, "weights": ak_hex}))
    regv = reg_retry("/register_model", json.dumps({"n": N, "weights": av_hex}))
    mq, mk, mv = regq["model_cid"], regk["model_cid"], regv["model_cid"]
    if not (mq == model_cid_py(N, araw_q) and mk == model_cid_py(N, araw_k)
            and mv == model_cid_py(N, araw_v)):
        raise SystemExit("FATAL: model mirror mismatch")
    dx_batches = [w["b_hex"] for w in windows]
    regdx = reg_retry("/register_dataset", json.dumps({"n": N, "batches": dx_batches}))
    dcidx = regdx["dataset_cid"]
    print(f"   M_q {mq[:14]}... M_k {mk[:14]}... M_v {mv[:14]}... D_x {dcidx[:14]}...")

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


    print("== [3/6] Q/K/V claims (provenanced, strict) ==")
    qkv = {"q": [], "k": [], "v": []}
    for w in windows:
        for leg, ahex, araw, mcid in (("q", aq_hex, araw_q, mq),
                                      ("k", ak_hex, araw_k, mk),
                                      ("v", av_hex, araw_v, mv)):
            ic = hashlib.sha256(araw + bytes.fromhex(w["b_hex"])).digest()
            body = json.dumps({"n": N, "a": ahex, "b": w["b_hex"],
                               "model_cid": mcid, "dataset_cid": dcidx,
                               "batch_index": w["idx"]})
            st_http, rbody = submit_retry(body, f"{leg}[{w['idx']}]")
            rj = json.loads(rbody)
            qkv[leg].append({"idx": w["idx"], "work_id": rj.get("work_id"),
                             "ic": ic.hex(), "cid_v1": content_cid_py(N, ic),
                             "cid_v2": cid_v2_py(N, ic.hex(), mcid)})
            print(f"   {leg.upper()}[{w['idx']}] -> work {rj.get('work_id')} ({st_http})")
            time.sleep(7.2)

    print("== [4/6] deriving the chain inputs from the NODE-VERIFIED outputs ==")
    derived = {}
    for leg in ("q", "k", "v"):
        for rec, w in zip(qkv[leg], windows):
            res, _ = poll_result(node, rec["work_id"], timeout_s=900)
            node_ok = res.get("verified") is True and res.get("status") == "DONE"
            cnode = hex_to_mat(res["result"], N) if node_ok else None
            cref = independent_gemm_modp(amats[leg], hex_to_mat(w["b_hex"], N), N)
            mirror = sum(1 for i in range(N) for j in range(N)
                         if cnode[i][j] == cref[i][j]) if node_ok else 0
            # the client's integer oracle must agree EXACTLY (signed)
            oracle = all(signed(cnode[i][j]) == int(w[leg.upper()][i][j])
                         for i in range(N) for j in range(N)) if node_ok else False
            rec.update({"verified": node_ok, "mirror": f"{mirror}/{N*N}",
                        "oracle_exact": oracle,
                        "C_hex": mat_to_hex(cnode) if node_ok else None})
            print(f"   {leg.upper()}[{rec['idx']}] verified={node_ok} "
                  f"mirror={mirror}/{N*N} oracle-exact={oracle}")
    # NOTE: the transpose derivation must run over the CANONICAL LE BYTES the
    # node returned (the verified artifact), exactly like the node's own op:
    def transpose_hex(c_hex):
        mat = hex_to_mat(c_hex, N)
        return "".join(mat[j][i].to_bytes(32, "little").hex()
                       for i in range(N) for j in range(N))

    # the S-claim paperwork: transpose(C_q) as the DERIVED model per window,
    # C_k as the DERIVED dataset batch per window
    for w, rq, rk in zip(windows, qkv["q"], qkv["k"]):
        w["s_a_hex"] = transpose_hex(rq["C_hex"])
        w["s_b_hex"] = rk["C_hex"]
        w["ctx_b_hex"] = qkv["v"][w["idx"]]["C_hex"]

    print("== [5/6] the SCORES + CONTEXT claims (node-enforced chain edges) ==")
    s_claims, ctx_claims = [], []
    for w in windows:
        reg_s = reg_retry("/register_model", json.dumps(
            {"n": N, "weights": w["s_a_hex"]}))
        ms = reg_s["model_cid"]
        reg_dk = reg_retry("/register_dataset", json.dumps(
            {"n": N, "batches": [w["s_b_hex"]]}))
        dk = reg_dk["dataset_cid"]
        ic_s = hashlib.sha256(bytes.fromhex(w["s_a_hex"]) + bytes.fromhex(w["s_b_hex"])).digest()
        body = json.dumps({"n": N, "a": w["s_a_hex"], "b": w["s_b_hex"],
                           "model_cid": ms, "dataset_cid": dk, "batch_index": 0,
                           "chain_a_parent": qkv["q"][w["idx"]]["cid_v1"],
                           "chain_a_op": "transpose",
                           "chain_b_parent": qkv["k"][w["idx"]]["cid_v1"],
                           "chain_b_op": "identity"})
        st_http, rbody = submit_retry(body, f"S[{w['idx']}]")
        rj = json.loads(rbody)
        s_claims.append({"idx": w["idx"], "work_id": rj.get("work_id"),
                         "http": st_http, "edges": rj.get("chain_edges"),
                         "ic": ic_s.hex()})
        print(f"   S[{w['idx']}] -> work {rj.get('work_id')} edges={rj.get('chain_edges')} ({st_http})")
        time.sleep(7.2)

    for w, rs in zip(windows, s_claims):
        res, _ = poll_result(node, rs["work_id"], timeout_s=900)
        node_ok = res.get("verified") is True and res.get("status") == "DONE"
        c_s = hex_to_mat(res["result"], N) if node_ok else None
        cref = independent_gemm_modp(hex_to_mat(w["s_a_hex"], N),
                                     hex_to_mat(w["s_b_hex"], N), N)
        mirror = sum(1 for i in range(N) for j in range(N)
                     if c_s[i][j] == cref[i][j]) if node_ok else 0
        oracle = all(signed(c_s[i][j]) == int(w["S"][i][j])
                     for i in range(N) for j in range(N)) if node_ok else False
        # THE CLIENT-PINNED SOFTMAX HOP (disclosed): derived from the
        # NODE-VERIFIED S, deterministic, but NOT node-re-derivable yet
        aq_w_hex = mat_to_hex(quantized_softmax_rows(
            np.array([[signed(c_s[i][j]) for j in range(N)] for i in range(N)])))
        w["aq_hex"] = aq_w_hex
        rs.update({"verified": node_ok, "mirror": f"{mirror}/{N*N}",
                   "oracle_exact": oracle})
        print(f"   S[{rs['idx']}] verified={node_ok} mirror={mirror}/{N*N} "
              f"oracle-exact={oracle} -> softmax hop (client-pinned, scale {SOFT_SCALE})")

    for w in windows:
        reg_c = reg_retry("/register_model", json.dumps(
            {"n": N, "weights": w["aq_hex"]}))
        mc = reg_c["model_cid"]
        reg_dv = reg_retry("/register_dataset", json.dumps(
            {"n": N, "batches": [w["ctx_b_hex"]]}))
        dv = reg_dv["dataset_cid"]
        ic_c = hashlib.sha256(bytes.fromhex(w["aq_hex"]) + bytes.fromhex(w["ctx_b_hex"])).digest()
        body = json.dumps({"n": N, "a": w["aq_hex"], "b": w["ctx_b_hex"],
                           "model_cid": mc, "dataset_cid": dv, "batch_index": 0,
                           "chain_b_parent": qkv["v"][w["idx"]]["cid_v1"],
                           "chain_b_op": "identity"})
        st_http, rbody = submit_retry(body, f"CTX[{w['idx']}]")
        rj = json.loads(rbody)
        ctx_claims.append({"idx": w["idx"], "work_id": rj.get("work_id"),
                           "http": st_http})
        print(f"   CTX[{w['idx']}] -> work {rj.get('work_id')} ({st_http})")
        time.sleep(7.2)

    ctx_report = []
    for w, rc in zip(windows, ctx_claims):
        res, _ = poll_result(node, rc["work_id"], timeout_s=900)
        node_ok = res.get("verified") is True and res.get("status") == "DONE"
        c_c = hex_to_mat(res["result"], N) if node_ok else None
        cref = independent_gemm_modp(hex_to_mat(w["aq_hex"], N),
                                     hex_to_mat(w["ctx_b_hex"], N), N)
        mirror = sum(1 for i in range(N) for j in range(N)
                     if c_c[i][j] == cref[i][j]) if node_ok else 0
        oracle = all(signed(c_c[i][j]) == int(w["CTX"][i][j])
                     for i in range(N) for j in range(N)) if node_ok else False
        ctx_report.append({"idx": w["idx"], "verified": node_ok,
                           "mirror": f"{mirror}/{N*N}", "oracle_exact": oracle})
        print(f"   CTX[{w['idx']}] verified={node_ok} mirror={mirror}/{N*N} "
              f"oracle-exact={oracle}")

    print("== [6/6] the probes: a-side tamper / op-confusion / b-side tamper / duplicate ==")
    time.sleep(6.5)
    w0 = windows[0]
    # P-a: ONE byte of the scores a-side (transpose bytes) flipped -> 400 chain_a
    tam_a = bytearray(bytes.fromhex(w0["s_a_hex"]))
    tam_a[5 * 32 + 3] ^= 1
    reg_dk0 = reg_retry("/register_dataset", json.dumps(
        {"n": N, "batches": [w0["s_b_hex"]]}))
    st_http, body = node.post_raw("/submit_gemm", json.dumps(
        {"n": N, "a": tam_a.hex(), "b": w0["s_b_hex"],
         "model_cid": reg_retry("/register_model", json.dumps(
             {"n": N, "weights": tam_a.hex()}))["model_cid"],
         "dataset_cid": reg_dk0["dataset_cid"], "batch_index": 0,
         "chain_a_parent": qkv["q"][0]["cid_v1"], "chain_a_op": "transpose",
         "chain_b_parent": qkv["k"][0]["cid_v1"], "chain_b_op": "identity"}))
    pj = json.loads(body)
    probe_a = {"http_status": st_http, "names_chain_a": "chain_a" in (pj.get("error") or ""),
               "verdict": f"REJECTED 400 BY THE CHAIN LAW (a-side, transpose)" if st_http == 400
                          and "chain_a" in (pj.get("error") or "")
                          else f"NOT REJECTED ({st_http}) — FAIL"}
    print(f"   P-a tampered a-side (transpose) -> {probe_a['verdict']}")
    time.sleep(6.5)
    # P-b: OP-CONFUSION — declare RELU where the true derivation is TRANSPOSE
    st_http, body = node.post_raw("/submit_gemm", json.dumps(
        {"n": N, "a": w0["s_a_hex"], "b": w0["s_b_hex"],
         "model_cid": reg_retry("/register_model", json.dumps(
             {"n": N, "weights": w0["s_a_hex"]}))["model_cid"],
         "dataset_cid": reg_dk0["dataset_cid"], "batch_index": 0,
         "chain_a_parent": qkv["q"][0]["cid_v1"], "chain_a_op": "relu",
         "chain_b_parent": qkv["k"][0]["cid_v1"], "chain_b_op": "identity"}))
    pj = json.loads(body)
    probe_op = {"http_status": st_http,
                "verdict": "REJECTED 400 (op confusion: relu != transpose derivation)"
                if st_http == 400 and "chain_a" in (pj.get("error") or "")
                else f"NOT REJECTED ({st_http}) — FAIL"}
    print(f"   P-b op-confusion (relu declared, transpose true) -> {probe_op['verdict']}")
    time.sleep(6.5)
    # P-c: ONE byte of the scores b-side (K bytes) flipped -> 400 chain_b
    tam_b = bytearray(bytes.fromhex(w0["s_b_hex"]))
    tam_b[11 * 32 + 0] ^= 1   # LSB flip: the value changes, the encoding stays canonical
    reg_dm = reg_retry("/register_model", json.dumps(
        {"n": N, "weights": w0["s_a_hex"]}))
    reg_db = reg_retry("/register_dataset", json.dumps(
        {"n": N, "batches": [bytes(tam_b).hex()]}))
    st_http, body = node.post_raw("/submit_gemm", json.dumps(
        {"n": N, "a": w0["s_a_hex"], "b": bytes(tam_b).hex(),
         "model_cid": reg_dm["model_cid"], "dataset_cid": reg_db["dataset_cid"],
         "batch_index": 0,
         "chain_a_parent": qkv["q"][0]["cid_v1"], "chain_a_op": "transpose",
         "chain_b_parent": qkv["k"][0]["cid_v1"], "chain_b_op": "identity"}))
    pj = json.loads(body)
    probe_b = {"http_status": st_http, "error": pj.get("error"),
               "names_chain_b": "chain_b" in (pj.get("error") or ""),
               "verdict": "REJECTED 400 BY THE CHAIN LAW (b-side, identity)"
               if st_http == 400 and "chain_b" in (pj.get("error") or "")
               else f"NOT REJECTED ({st_http}) — FAIL"}
    print(f"   P-c tampered b-side (K) -> {probe_b['verdict']}")
    time.sleep(6.5)
    # P-d: duplicate Q[0] -> 409 with the v2 mirror
    st_http, body = submit_retry(json.dumps(
        {"n": N, "a": aq_hex, "b": windows[0]["b_hex"],
         "model_cid": mq, "dataset_cid": dcidx, "batch_index": 0}), "dup probe")
    pj = json.loads(body)
    probe_dup = {"http_status": st_http, "error": pj.get("error"),
                 "v2_matches_mirror": pj.get("content_identity_v2") == qkv["q"][0]["cid_v2"]}
    print(f"   P-d duplicate Q[0] -> HTTP {st_http} (v2 mirror: {probe_dup['v2_matches_mirror']})")

    # ---- pool receipt chase
    total_expected = 5 * WINDOWS
    pool_receipt = None
    for _ in range(600):
        time.sleep(1.0)
        try:
            v = node.get("/verifier")
            if (v.get("demand", {}).get("settled_provenanced") or 0) >= total_expected:
                pool_receipt = v
                break
        except Exception:
            pass
    dem = (pool_receipt or {}).get("demand", {})
    pr = (pool_receipt or {}).get("pool", {})
    chainv = (pool_receipt or {}).get("chain", {})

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
                    zeros.append(line.split(": ", 1)[1].split(" — ")[0].strip())
    except FileNotFoundError:
        print("   WARN: node log not found")

    try:
        commit = subprocess.run(["git", "rev-parse", "--short=12", "HEAD"],
                                cwd=args.repo, capture_output=True, text=True,
                                timeout=10).stdout.strip()
    except Exception:
        commit = "unknown"

    g1 = all(r["verified"] and r["mirror"] == f"{N*N}/{N*N}" and r["oracle_exact"]
             for leg in ("q", "k", "v") for r in qkv[leg])
    g2 = all(r["verified"] and r["mirror"] == f"{N*N}/{N*N}" and r["oracle_exact"]
             and r["edges"] and "transpose" in json.dumps(r["edges"])
             for r in s_claims)
    g3 = probe_a["http_status"] == 400 and probe_a["names_chain_a"]
    g4 = probe_op["http_status"] == 400
    g5 = probe_b["http_status"] == 400 and probe_b["names_chain_b"]
    g6 = probe_dup["http_status"] == 409 and probe_dup["v2_matches_mirror"]
    g7 = all(r["verified"] and r["mirror"] == f"{N*N}/{N*N}" and r["oracle_exact"]
             for r in ctx_report)
    g8 = (pr.get("pass") is True) and (dem.get("settled_provenanced") == total_expected) \
        and (chainv.get("zero_broken") == 0)
    gates = [("G1 Q/K/V claims verified 4225/4225 + integer-oracle exact", g1),
             ("G2 scores claims verified with BOTH chain edges node-enforced "
              "(transpose a-side + identity b-side)", g2),
             ("G3 tampered a-side rejected 400 naming chain_a", g3),
             ("G4 op-confusion (relu != transpose) rejected 400", g4),
             ("G5 tampered b-side rejected 400 naming chain_b", g5),
             ("G6 duplicate 409 with v2 mirror match", g6),
             ("G7 context claims verified (quantized-softmax a-side, V b-side)", g7),
             ("G8 pool passes; demand counters match; zero chain breaks", g8)]
    ok = all(v for _, v in gates)
    receipt = {
        "experiment": "hsma_p13_attention_path",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "node": args.node, "software_commit": commit,
        "policy": "strict (--demand-policy strict); shape law "
                  f"{st.get('shape_law')} (full-shape claims here)",
        "milestone": "P13-D: the ATTENTION GEMMs ride the external claim path "
                     "with node-enforced derivation edges (the BitcoinTalk "
                     "'attention GEMM' announcement, made runnable)",
        "graph": {
            "tokens": "the 65 feature positions (mechanism demo, not a quality demo)",
            "layers": ["Q = W_q x X^T (claim, model-bound, provenanced)",
                       "K = W_k x X^T (claim, model-bound, provenanced)",
                       "V = W_v x X^T (claim, model-bound, provenanced)",
                       "S = Q^T x K (claim: chain_a TRANSPOSE + chain_b IDENTITY, node-enforced)",
                       "Aq = round(2^15 x softmax(S)) (CLIENT-PINNED hop, from the verified S)",
                       "CTX = Aq x V (claim: chain_b IDENTITY node-enforced; a-side derived model)"],
            "projections": "int8 quantized random projections (NOT trained heads) — "
                           "this receipt proves the PATH, no accuracy claim",
            "softmax": "quantized (round(2^15 x softmax)) over the node-verified scores; "
                       "DETERMINISTIC client-side; the node cannot re-derive it yet "
                       "(the certified-table softmax law is future work) — residual #6, "
                       "disclosed not blurred",
        },
        "claims": {"qkv": [{k: r[k] for k in ("idx", "work_id", "verified", "mirror",
                                              "oracle_exact")} for leg in ("q", "k", "v")
                            for r in qkv[leg]],
                   "scores": s_claims, "context": ctx_report},
        "probes": {"a_side_tamper": probe_a, "op_confusion": probe_op,
                   "b_side_tamper": probe_b, "duplicate": probe_dup},
        "chain_law_counters": chainv,
        "pool_receipt": {"pool": pr, "demand": dem},
        "settled_zeros": zeros[:6],
        "gates": [{"gate": g[0], "pass": g[1]} for g in gates],
        "verdict": ("P13-D COMPLETE: the attention GEMMs ride the external claim path "
                    "with the node enforcing BOTH sides of the scores derivation "
                    "(transpose and identity edges) and rejecting tampered inputs, "
                    "op confusion and duplicates — the softmax hop is the honest "
                    "client-pinned residual, disclosed in this receipt."
                    if ok else "VERDICT: FAIL/PARTIAL — the failing gates above ARE the honest gaps"),
        "honest_scope": {
            "what_this_proves": "attention GEMMs node-verified on the external claim path "
                                "with node-enforced graph edges on both operand sides; the "
                                "chain law catches tamper AND op-confusion",
            "what_this_does_NOT_prove": "softmax/LayerNorm node-side re-derivation (residual "
                                        "#6); trained attention heads (random projections); "
                                        "cross-node anything; two machines",
            "scope": "ONE solo node, strict policy",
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
