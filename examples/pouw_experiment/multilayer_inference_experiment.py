#!/usr/bin/env python3
"""
HSMA :: multilayer_inference_experiment.py - P18: a GENUINE multi-layer model
inference in which every operation consumes the actual preceding layer's
NODE-VERIFIED output, and the FINAL logits are checked against an independent
integer oracle.

The external audit's P18 ask, verbatim: "Build a real multi-layer inference
chain. Use trained W1, a real LayerNorm hop, trained W2, and a final readout.
Every operation should consume the actual preceding layer's verified output."
and "Show that the node-verified final logits match an independent integer
oracle, not merely that each intermediate GEMM matches."

THE MODEL (one training law, numpy, seed 42 — float training is LOCAL CONTEXT
only and never substitutes for the field checks):
    z1     = W1 x                  (65 inputs: 64 pixels + bias  -> 65 features)
    h1     = LayerNorm_sample(z1) * gamma + beta     (per SAMPLE, over the 65
                                                     features — the conventional
                                                     LayerNorm axis)
    logits = W2 h1                 (10 classes)
Float test accuracy and the EXACT integer law's accuracy are both reported.

THE AXIS (P18 finding, DEF-435 / CA-R409): in the claim convention C = A*B
(A = weights: features x inputs, B = data: inputs x samples) the verified
result is features x samples, so a model LayerNorm must normalize each
COLUMN. The node commits the per-sample derivation ("layernorm_sample") and,
when the parent's registered model carries gamma/beta, its affine form
("layernorm_sample_affine"); gamma/beta ride the VERSIONED model commitment
(HSMA/POUW/MODEL/v2), so a client cannot substitute its own parameters.

THE CHAIN (every hop rides the real strict claim path, recompute mode):
    L1 = W1 x X_a^T       claim 1: model-bound (v2 cid with gamma/beta) +
                          provenanced; node-verified; at settlement the node
                          commits layernorm_sample_affine(L1; gamma, beta)
    H1 = affine LN(L1)    the client mirrors the exact integer law over the
                          NODE-VERIFIED L1 (Newton root) and registers H1 as
                          the dataset of the next claim
    LG = W2 x H1          claim 2: a = W2 (rows_m = 10 semantic classes),
                          b = H1 with chain_b_parent = cid(L1),
                          chain_b_op = layernorm_sample_affine — the node
                          RE-DERIVES H1 from the verified L1 and the model's
                          gamma/beta; the client's bytes must match
    ORACLE                 a PURE-PYTHON integer forward pass from the RAW
                          inputs (integer GEMM mod p -> the LN law with
                          math.isqrt as a SECOND root algorithm -> the affine
                          law -> integer GEMM mod p); the node's final logits
                          must equal it element for element

THE PROBES (all expected to be REFUSED at the door with a named status):
    P-a one element of H1 perturbed (canonical-safe)          -> 400 MISMATCH
    P-b the affine-free per-sample bytes declared as affine    -> 400 MISMATCH
    P-c the row-wise (batch-axis) bytes declared per-sample    -> 400 MISMATCH
        (the AXIS probe — the P17 op's output can never pass as a model LN)
    P-d H1 computed with a TAMPERED gamma (2x)                 -> 400 MISMATCH
        (the parameters are the MODEL's, not the client's)
    P-e the affine op against a parent bound to an AFFINE-FREE model
                                                               -> 400 AFFINE_UNBOUND

Honest scope (stated in the receipt): ONE solo node, strict policy, recompute
mode; a 65-sample batch; the model is small (digits); the chain registry is
node-local; not a transformer (GELU/RMSNorm/rotary remain open).
"""
import argparse
import hashlib
import json
import math
import random
import re
import sys
import time

import numpy as np
from sklearn.datasets import load_digits
from sklearn.model_selection import train_test_split

sys.path.insert(0, __file__.rsplit("/", 1)[0] or ".")
from hsma_inference_settlement_experiment import (
    P, Node, encode_fe, mat_to_hex, hex_to_mat, independent_gemm_modp, signed, poll_result)
from complete_model_v2 import content_cid_py
from p12_demand_experiment import dataset_cid_py, batch_cid_py
import provenance  # CA-R404

N = 65
READOUT_ROWS = 10
HALF = (P - 1) // 2
DOMAIN = 1 << 32
LN_SCALE = 1 << 15


# ---------------------------------------------------------------- the training law
def train_ln_model(seed_w=42, epochs=120, lr=0.01, batch=32):
    """Train z1 = W1 x; h1 = LN_sample(z1)*gamma + beta; logits = W2 h1 on the
    real digits dataset. Returns the int8 weights, the integer affine
    parameters (scale 2^15), the split, and the accuracies."""
    digits = load_digits()
    X = digits.data.astype(np.float64)          # 1797 x 64, integer pixels 0..16
    y = digits.target
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, random_state=7)
    Xtr65 = np.hstack([Xtr, np.ones((Xtr.shape[0], 1))])
    Xte65 = np.hstack([Xte, np.ones((Xte.shape[0], 1))])
    d = 65
    rng = np.random.RandomState(seed_w)
    W1 = rng.normal(0, 0.08, size=(d, d))
    W2 = rng.normal(0, 0.10, size=(10, d))
    g = np.ones(d)
    b = np.zeros(d)

    def fwd(X65):
        z = X65 @ W1.T
        mu = z.mean(1, keepdims=True)
        var = ((z - mu) ** 2).mean(1, keepdims=True)
        s = np.sqrt(var + 1.0)
        hh = (z - mu) / s
        h = hh * g + b
        return z, mu, s, hh, h, h @ W2.T

    onehot = np.eye(10)[ytr]
    for ep in range(epochs):
        idx = rng.permutation(len(Xtr65))
        for st in range(0, len(idx), batch):
            bi = idx[st:st + batch]
            xb = Xtr65[bi]
            z, mu, s, hh, h, logits = fwd(xb)
            sm = np.exp(logits - logits.max(1, keepdims=True))
            sm /= sm.sum(1, keepdims=True)
            dlog = (sm - onehot[bi]) / len(bi)
            dh = dlog @ W2
            dW2 = dlog.T @ h
            dhh = dh * g
            dg = (dh * hh).sum(0)
            db = dh.sum(0)
            m1 = dhh.mean(1, keepdims=True)
            m2 = (dhh * hh).mean(1, keepdims=True)
            dz = (dhh - m1 - hh * m2) / s
            dW1 = dz.T @ xb
            W1 -= lr * dW1
            W2 -= lr * dW2
            g -= lr * dg
            b -= lr * db
        lr *= 0.99
    _, _, _, _, _, logits = fwd(Xte65)
    acc_float = float((logits.argmax(1) == yte).mean())
    # int8 symmetric quantization of both layers (the SAME law as the earlier
    # model experiments); the affine parameters at scale 2^15
    W1q = np.clip(np.round(W1 / np.abs(W1).max() * 127), -127, 127).astype(np.int64)
    W2q = np.clip(np.round(W2 / np.abs(W2).max() * 127), -127, 127).astype(np.int64)
    W2q65 = np.vstack([W2q, np.zeros((N - READOUT_ROWS, N), dtype=np.int64)])
    gq = np.round(g * LN_SCALE).astype(np.int64)
    bq = np.round(b * LN_SCALE).astype(np.int64)
    return W1q, gq, bq, W2q65, acc_float, Xte65, yte


# ---------------------------------------------------------------- the law mirrors
def fd(a, b):
    """TRUE floor division (Python semantics; the C++ law implements this)."""
    return a // b


def ln_core(s, root="newton"):
    """The DEF-433 v2/DEF-434 integer law on ONE vector. The degenerate test
    is on the INPUTS (|s_i| >= 2^32), exactly like the C++ law."""
    n = len(s)
    if any(abs(x) >= DOMAIN for x in s):
        return [0] * n, True
    T = sum(s)
    mu = fd(2 * T + n, 2 * n)
    dl = [x - mu for x in s]
    den = sum(x * x for x in dl) + n
    r_arg = n * den * (1 << 32)
    if root == "isqrt":
        R = math.isqrt(r_arg)
    else:                                   # Newton, floor — the C++ loop
        R = r_arg
        while True:
            nxt = (R + r_arg // R) // 2
            if nxt >= R:
                break
            R = nxt
    out = []
    for x in dl:
        num = 2 * LN_SCALE * x * (n << 16) + R
        den2 = 2 * R
        out.append(fd(num, den2))
    return out, False


def affine_row(y, g, b):
    """x_i = floor((2*y_i*g_i + 2^15)/2^16) + b_i — the DEF-435 affine law."""
    out = []
    for yi, gi, bi in zip(y, g, b):
        out.append(fd(2 * yi * gi + LN_SCALE, 1 << 16) + bi)
    return out


def ln_sample_affine_hex(c_hex, g, b, root="newton"):
    """The per-sample affine LayerNorm over a node result (features x samples):
    column j is sample j's feature vector. Returns (hex, degenerate_any)."""
    mat = hex_to_mat(c_hex, N)
    out = [[0] * N for _ in range(N)]
    degenerate_any = False
    for j in range(N):
        col = [signed(mat[k][j]) for k in range(N)]
        y, deg = ln_core(col, root)
        degenerate_any = degenerate_any or deg
        x = [0] * N if deg else affine_row(y, g, b)
        for k in range(N):
            out[k][j] = x[k]
    raw = b"".join(encode_fe(v) for row in out for v in row)
    return raw.hex(), degenerate_any


def ln_rows_affine_free_hex(c_hex):
    """The ROW-wise (batch-axis) op — the P15/P17 'layernorm' — for the axis probe."""
    mat = hex_to_mat(c_hex, N)
    out = []
    for i in range(N):
        row = [signed(mat[i][j]) for j in range(N)]
        y, _ = ln_core(row)
        out.extend(y)
    return b"".join(encode_fe(v) for v in out).hex()


def model_cid_v2_py(n, a_raw, g_raw, b_raw):
    return hashlib.sha256(b"HSMA/POUW/MODEL/v2" + n.to_bytes(4, "little") + a_raw + g_raw + b_raw).hexdigest()


def model_cid_v1_py(n, a_raw):
    return hashlib.sha256(b"HSMA/POUW/MODEL/v1" + n.to_bytes(4, "little") + a_raw).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", default="http://localhost:33233")
    ap.add_argument("--node-log", default="node.log")
    ap.add_argument("--receipt", default="receipts/receipt_multilayer_inference.json")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--node-bin", default="")
    ap.add_argument("--node-cmd", default="")
    ap.add_argument("--build-type", default="MinSizeRel")
    args = ap.parse_args()
    n = N

    print("== [1/6] node handshake (strict + exact; recompute mode) ==")
    t_start = time.time()
    node = Node(args.node)
    node.api_key()
    st = node.get("/api")
    if st.get("demand_policy") != "strict" or st.get("shape_law") != "exact":
        raise SystemExit("FATAL: boot the node with --demand-policy strict --shape-law exact")

    def reg_retry(path, body_json, max_wait=240):
        t0 = time.time()
        while True:
            sth, rb = node.post_raw(path, body_json)
            if sth != 429:
                return sth, json.loads(rb)
            if time.time() - t0 > max_wait:
                raise SystemExit(f"FATAL: rate-limited too long on {path}")
            print(f"      rate-limited (429) on {path} - waiting 30s")
            time.sleep(30)

    def submit_retry(body_json, what=""):
        t0 = time.time()
        while True:
            sth, rb = node.post_raw("/submit_gemm", body_json)
            if sth != 429:
                return sth, json.loads(rb)
            if time.time() - t0 > 600:
                raise SystemExit(f"FATAL: rate-limited too long on {what}")
            print(f"      rate-limited (429) on {what} — waiting 30s")
            time.sleep(30)

    print("== [2/6] training the model (W1, gamma, beta, W2 — one law) ==")
    W1q, gq, bq, W2q65, acc_float, Xte65, yte = train_ln_model()
    print(f"   float test accuracy = {acc_float:.4f}; gamma in [{(gq / LN_SCALE).min():.3f}, "
          f"{(gq / LN_SCALE).max():.3f}], beta max |.| = {np.abs(bq).max() / LN_SCALE:.3f}")
    a1_hex = mat_to_hex(W1q)
    a1_raw = bytes.fromhex(a1_hex)
    a2_hex = mat_to_hex(W2q65)
    a2_raw = bytes.fromhex(a2_hex)
    g_raw = b"".join(encode_fe(int(v)) for v in gq)
    b_raw = b"".join(encode_fe(int(v)) for v in bq)
    g_list = [int(v) for v in gq]
    b_list = [int(v) for v in bq]

    # ---- the independent integer oracle over the WHOLE test set (local context
    # for accuracy) and over the 65-sample claim batch (the verified check)
    def oracle_logits(X65_rows):
        X = X65_rows.astype(np.int64)
        z = X @ W1q.T                                   # samples x 65 (exact ints)
        h = np.zeros_like(z)
        for r in range(z.shape[0]):
            y, deg = ln_core([int(v) for v in z[r]], root="isqrt")
            h[r] = [0] * N if deg else affine_row(y, g_list, b_list)
        return (h @ W2q65.T.astype(np.int64))           # samples x 65 (rows 10.. zero)

    t_or = time.time()
    lg_or_all = oracle_logits(Xte65)
    acc_int = float((lg_or_all[:, :READOUT_ROWS].argmax(1) == yte).mean())
    print(f"   integer-law test accuracy (independent oracle, isqrt root) = {acc_int:.4f} "
          f"({len(yte)} samples, {time.time() - t_or:.1f}s)")

    print("== [3/6] register the model WITH its affine parameters (v2 cid) + the batch ==")
    st_m, m1 = reg_retry("/register_model", json.dumps(
        {"n": N, "weights": a1_hex, "gamma": g_raw.hex(), "beta": b_raw.hex()}))
    mcid1 = m1.get("model_cid", "")
    if st_m != 200 or mcid1 != model_cid_v2_py(N, a1_raw, g_raw, b_raw) or m1.get("affine") is not True:
        raise SystemExit(f"FATAL: v2 model registration mismatch: HTTP {st_m} {str(m1)[:200]}")
    st_m2, m2 = reg_retry("/register_model", json.dumps({"n": N, "weights": a2_hex}))
    mcid2 = m2.get("model_cid", "")
    if st_m2 != 200 or mcid2 != model_cid_v1_py(N, a2_raw):
        raise SystemExit("FATAL: readout model registration mismatch")
    # the SAME weights registered WITHOUT affine parameters — a different model
    st_m3, m3 = reg_retry("/register_model", json.dumps({"n": N, "weights": a1_hex}))
    mcid1_free = m3.get("model_cid", "")
    if mcid1_free != model_cid_v1_py(N, a1_raw) or mcid1_free == mcid1:
        raise SystemExit("FATAL: the affine-free model must have the v1 cid, distinct from v2")
    print(f"   model v2 cid {mcid1[:14]}... (gamma/beta bound); affine-free v1 cid {mcid1_free[:14]}...")

    def dataset(batch_rows):
        b_hex = mat_to_hex(batch_rows.T)
        cid = reg_retry("/register_dataset", json.dumps({"n": N, "batches": [b_hex]}))[1].get("dataset_cid", "")
        if cid != dataset_cid_py(N, [batch_cid_py(bytes.fromhex(b_hex))]):
            raise SystemExit("FATAL: dataset mirror mismatch")
        return b_hex, cid

    Xa = Xte65[:N].astype(np.int64)
    b1_hex, dcid1 = dataset(Xa)

    print("== [4/6] LAYER 1: L1 = W1 x Xa^T (model-bound v2 + provenanced) ==")
    ic1 = hashlib.sha256(a1_raw + bytes.fromhex(b1_hex)).digest()
    st1, rj1 = submit_retry(json.dumps({"n": N, "a": a1_hex, "b": b1_hex, "model_cid": mcid1,
                                        "dataset_cid": dcid1, "batch_index": 0}), "L1")
    wid1 = rj1.get("work_id")
    print(f"   L1 -> HTTP {st1} work_id={wid1}")
    res1, _ = poll_result(node, wid1, timeout_s=900)
    l1_ok = res1.get("verified") is True and res1.get("status") == "DONE"
    c1_hex = res1.get("result") if l1_ok else None
    c1 = hex_to_mat(c1_hex, N) if l1_ok else None
    # the oracle's own layer 1 from the RAW inputs (integer GEMM mod p)
    cref1 = independent_gemm_modp(W1q, [[int(v) for v in row] for row in Xa.T], N)
    mirror1 = sum(1 for i in range(N) for j in range(N) if c1[i][j] == cref1[i][j]) if l1_ok else 0
    print(f"   L1 verified={l1_ok} mirror={mirror1}/{N*N}")
    parent_cid = content_cid_py(N, ic1)

    # THE HOP: the client mirrors the affine per-sample law over the VERIFIED L1
    h1_hex, h1_deg = ln_sample_affine_hex(c1_hex, g_list, b_list, root="newton") if l1_ok else ("", True)
    if h1_deg:
        raise SystemExit("FATAL: a consumed column hit the DEGENERATE marker")
    # the oracle's hop (isqrt root) must agree with the client's (Newton)
    h1_or_hex, _ = ln_sample_affine_hex(c1_hex, g_list, b_list, root="isqrt")
    hop_agree = (h1_hex == h1_or_hex)
    print(f"   H1 = affine LN_sample(L1) mirrored over the verified L1 (degenerate={h1_deg}; "
          f"Newton == isqrt: {hop_agree})")

    print("== [5/6] LAYER 2 (the READOUT): LG = W2 x H1 — chain-enforced, rows_m=10 ==")
    # H1 is (features x samples): register it as the claim's b bytes directly
    st_d2, d2 = reg_retry("/register_dataset", json.dumps({"n": N, "batches": [h1_hex]}))
    dcid2 = d2.get("dataset_cid", "")
    if dcid2 != dataset_cid_py(N, [batch_cid_py(bytes.fromhex(h1_hex))]):
        raise SystemExit("FATAL: H1 dataset mirror mismatch")
    st2, rj2 = submit_retry(json.dumps({"n": N, "a": a2_hex, "b": h1_hex, "model_cid": mcid2,
                                        "dataset_cid": dcid2, "batch_index": 0, "rows_m": READOUT_ROWS,
                                        "chain_b_parent": parent_cid, "chain_b_op": "layernorm_sample_affine"}), "readout")
    wid2 = rj2.get("work_id")
    edges2 = rj2.get("chain_edges")
    print(f"   readout -> HTTP {st2} work_id={wid2} edges={edges2}")
    res2, _ = poll_result(node, wid2, timeout_s=900) if wid2 else ({}, 0)
    l2_ok = res2.get("verified") is True and res2.get("status") == "DONE"
    lg_node = hex_to_mat(res2.get("result"), N) if l2_ok else None
    # THE FINAL-OUTPUT CHECK: the node's logits vs the independent oracle's
    # the oracle returns (samples x classes); the node's LG = W2 x H1 is
    # (classes x samples) — transpose the oracle into the node's layout
    lg_or_rows = oracle_logits(Xa)
    lg_or = [[int(lg_or_rows[s][c]) % P for s in range(N)] for c in range(N)]
    final_match = sum(1 for i in range(N) for j in range(N)
                      if lg_node[i][j] == lg_or[i][j]) if l2_ok else 0
    zeros_tail = all(lg_node[i][j] == 0 for i in range(READOUT_ROWS, N) for j in range(N)) if l2_ok else False
    # accuracy of the NODE-VERIFIED logits on the batch (argmax over the 10 classes)
    preds_node = [max(range(READOUT_ROWS), key=lambda i: signed(lg_node[i][j])) for j in range(N)] if l2_ok else []
    preds_or = [max(range(READOUT_ROWS), key=lambda i: signed(lg_or[i][j])) for j in range(N)]
    acc_batch = sum(1 for j in range(N) if preds_node[j] == int(yte[j])) / N if l2_ok else 0.0
    acc_or_batch = sum(1 for j in range(N) if preds_or[j] == int(yte[j])) / N
    print(f"   final logits: node == oracle {final_match}/{N*N}; zero tail rows {zeros_tail}; "
          f"batch accuracy node={acc_batch:.4f} oracle={acc_or_batch:.4f}; argmax agree="
          f"{sum(1 for j in range(N) if preds_node and preds_node[j] == preds_or[j])}/{N}")

    print("== probes: perturbed H1 / stage confusion / AXIS confusion / tampered gamma / affine-free parent ==")
    probes = {}

    def probe(name, body_hex, op, parent, expect_status, parent_label=""):
        # the probe's bytes are REGISTERED first, so the demand gate passes
        # and the CHAIN gate is the layer under test (unregistered bytes would
        # be refused by provenance before the derivation is ever checked)
        _, dp = reg_retry("/register_dataset", json.dumps({"n": N, "batches": [body_hex]}))
        sth, rb = submit_retry(json.dumps({"n": N, "a": a2_hex, "b": body_hex, "model_cid": mcid2,
                                           "dataset_cid": dp.get("dataset_cid", ""), "batch_index": 0,
                                           "rows_m": READOUT_ROWS,
                                           "chain_b_parent": parent, "chain_b_op": op}), name)
        err = rb.get("error") or ""
        ok = sth == 400 and expect_status in err and "chain_b" in err
        probes[name] = {"http": sth, "expected": expect_status, "rejected": ok,
                        "error": err[:160] + (" [" + parent_label + "]" if parent_label else "")}
        print(f"   {name} -> HTTP {sth} ({'refused' if ok else 'FAIL'}) {err[:110]}")
        return ok

    # P-a: ONE canonical-safe element of H1 perturbed (a small positive value, low bit)
    tam = bytearray(bytes.fromhex(h1_hex))
    tam_idx = None
    for e in range(N * N):
        v = int.from_bytes(tam[e * 32:(e + 1) * 32], "little")
        if 0 < v < HALF and v < (1 << 32):
            tam[e * 32] ^= 1
            tam_idx = e
            break
    assert tam_idx is not None
    pa = probe("P-a perturbed H1", bytes(tam).hex(), "layernorm_sample_affine", parent_cid, "MISMATCH")
    # P-b: the affine-free per-sample bytes declared as the affine op
    h1_free_hex, _ = (lambda c: (ln_sample_affine_hex(c, [LN_SCALE] * N, [0] * N)))(c1_hex)
    pb = probe("P-b affine-free bytes declared affine", h1_free_hex, "layernorm_sample_affine", parent_cid, "MISMATCH")
    # P-c: the AXIS probe — row-wise (batch-axis) bytes declared per-sample
    pc = probe("P-c row-wise (batch-axis) bytes declared per-sample", ln_rows_affine_free_hex(c1_hex),
               "layernorm_sample", parent_cid, "MISMATCH")
    # P-d: H1 computed with a TAMPERED gamma (2x) — the model's gamma is the law
    h1_tam_hex, _ = ln_sample_affine_hex(c1_hex, [2 * v for v in g_list], b_list)
    pd = probe("P-d tampered gamma (2x)", h1_tam_hex, "layernorm_sample_affine", parent_cid, "MISMATCH")
    # P-e: a parent bound to the AFFINE-FREE model (fresh batch) + the affine op
    time.sleep(6.5)
    Xc = Xte65[N:2 * N].astype(np.int64)
    b3_hex, dcid3 = dataset(Xc)
    ic3 = hashlib.sha256(a1_raw + bytes.fromhex(b3_hex)).digest()
    st3, rj3 = submit_retry(json.dumps({"n": N, "a": a1_hex, "b": b3_hex, "model_cid": mcid1_free,
                                        "dataset_cid": dcid3, "batch_index": 0}), "L1 affine-free")
    wid3 = rj3.get("work_id")
    res3, _ = poll_result(node, wid3, timeout_s=900) if wid3 else ({}, 0)
    l3_ok = res3.get("verified") is True
    parent3 = content_cid_py(N, ic3)
    h1c_hex, _ = ln_sample_affine_hex(res3.get("result"), g_list, b_list) if l3_ok else ("", True)
    st_d3, d3 = reg_retry("/register_dataset", json.dumps({"n": N, "batches": [h1c_hex]}))
    dcid3b = d3.get("dataset_cid", "")
    sth, rb = submit_retry(json.dumps({"n": N, "a": a2_hex, "b": h1c_hex, "model_cid": mcid2,
                                       "dataset_cid": dcid3b, "batch_index": 0, "rows_m": READOUT_ROWS,
                                       "chain_b_parent": parent3, "chain_b_op": "layernorm_sample_affine"}), "affine vs free parent")
    pe = sth == 400 and "AFFINE_UNBOUND" in (rb.get("error") or "")
    probes["P-e affine op vs affine-free parent"] = {"http": sth, "expected": "AFFINE_UNBOUND", "rejected": pe,
                                                    "error": (rb.get("error") or "")[:160]}
    print(f"   P-e affine op vs affine-free parent -> HTTP {sth} ({'refused' if pe else 'FAIL'}) {(rb.get('error') or '')[:110]}")

    gates = [
        ("G1 the model's gamma/beta are BOUND to the model commitment (v2 cid; the affine-free "
         "registration of the same weights is a DIFFERENT model)", mcid1 != mcid1_free and m1.get("affine") is True),
        ("G2 layer 1 verified against the integer GEMM oracle (4225/4225)", l1_ok and mirror1 == N * N),
        ("G3 the client's affine-LN hop over the verified L1 agrees across two independent root "
         "algorithms (Newton == isqrt) and no column is degenerate", hop_agree and not h1_deg),
        ("G4 the readout consumed H1 through the node-enforced chain edge "
         "(chain_b_op = layernorm_sample_affine, rows_m = 10)", st2 == 200 and wid2 is not None),
        ("G5 the FINAL node-verified logits equal the independent integer oracle (4225/4225) "
         "and the padded rows are zero", l2_ok and final_match == N * N and zeros_tail),
        ("G6 the five probes are refused with the named status (perturbed H1, stage confusion, "
         "AXIS confusion, tampered gamma, affine-free parent)", pa and pb and pc and pd and pe),
    ]
    ok = all(v for _, v in gates)
    prov = provenance.collect(repo=args.repo, node_bin=args.node_bin, build_type=args.build_type,
                              node_cmd=args.node_cmd, experiment_cmd=" ".join(sys.argv))
    provenance.guard(prov)
    receipt = {
        "experiment": "hsma_p18_multilayer_inference",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "node": args.node, "software_commit": prov["git_commit"],
        "policy": "strict; shape law exact; recompute mode",
        "milestone": "P18 (the external audit's first priority): a GENUINE multi-layer model "
                     "inference — trained W1, a real per-sample LayerNorm hop with gamma/beta "
                     "BOUND to the model commitment, trained W2, a final readout — every op "
                     "consuming the preceding layer's NODE-VERIFIED output, the final logits "
                     "checked against an independent integer oracle",
        "model": {
            "architecture": "z1 = W1 x (65 -> 65, bias folded); h1 = LayerNorm_sample(z1) * gamma + beta "
                            "(per SAMPLE over the 65 features — the conventional LayerNorm axis); "
                            "logits = W2 h1 (10 classes)",
            "training_law": "numpy SGD, seed 42, 120 epochs (float training is LOCAL CONTEXT only)",
            "float_test_accuracy": acc_float,
            "integer_law_test_accuracy": acc_int,
            "gamma_range": [float((gq / LN_SCALE).min()), float((gq / LN_SCALE).max())],
            "beta_absmax": float(np.abs(bq).max() / LN_SCALE),
            "model_cid_v2": mcid1, "model_cid_v1_same_weights": mcid1_free, "readout_model_cid": mcid2,
        },
        "chain": ["L1 = W1 x Xa^T (claim 1: model-bound v2 + provenanced; node-verified)",
                  "H1 = affine LN_sample(L1) with the MODEL's gamma/beta (node-committed at "
                  "settlement; the client's exact-integer mirror bytes must equal the node's)",
                  "LG = W2 x H1 (claim 2: chain_b_parent = cid(L1), chain_b_op = "
                  "layernorm_sample_affine, rows_m = 10 — node-enforced)"],
        "claims": {"layer1_L1": {"work_id": wid1, "verified": l1_ok, "mirror": f"{mirror1}/{N*N}"},
                   "readout_LG": {"work_id": wid2, "http": st2, "verified": l2_ok,
                                  "final_logits_vs_oracle": f"{final_match}/{N*N}",
                                  "zero_tail_rows": zeros_tail}},
        "final_output": {"node_logits_equal_independent_oracle": final_match == N * N,
                         "batch_accuracy_node_verified": acc_batch,
                         "batch_accuracy_oracle": acc_or_batch,
                         "batch_size": N,
                         "oracle": "pure-Python integer forward from the RAW inputs (integer GEMM mod p, "
                                   "LN law with math.isqrt, affine law, integer GEMM mod p)"},
        "probes": probes,
        "gates": [{"gate": g[0], "pass": g[1]} for g in gates],
        "verdict": ("P18 VERIFIED: a trained two-layer model with a per-sample LayerNorm whose "
                    "gamma/beta ride the model commitment runs as a node-enforced claim chain; the "
                    "final node-verified logits equal the independent integer oracle and every "
                    "probe (perturbation, stage/axis confusion, tampered gamma, affine-free "
                    "parent) is refused with a named status."
                    if ok else "VERDICT: FAIL/PARTIAL — the failing gates above ARE the honest gaps"),
        "honest_scope": {
            "what_this_proves": "a conventional multi-layer inference (linear -> per-sample "
                                "LayerNorm with model-bound affine parameters -> linear readout) is a "
                                "chain-enforced computation on the node, with the FINAL output verified "
                                "against an independent oracle",
            "what_this_does_NOT_prove": "a transformer (GELU/RMSNorm/rotary remain open, each to "
                                        "state its integer law first); cross-node once-only settlement; "
                                        "a restart-safe registry; model quality beyond the digits dataset",
            "scope": "ONE solo node, strict policy, recompute mode, one 65-sample batch",
            "api_key": "REDACTED (policy: never stored or logged)"},
        "timing": {"total_s": round(time.time() - t_start, 1)},
        "provenance": prov,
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
