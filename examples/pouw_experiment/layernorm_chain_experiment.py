#!/usr/bin/env python3
"""
HSMA :: layernorm_chain_experiment.py - P17-A: the LayerNorm-CONSUMING
inference chain (the external audit's first P17 priority: "Use the corrected
v2 operation inside an actual model chain. Show that the node derives the
same LayerNorm output from the verified parent and that the next computation
consumes that output.").

THE CHAIN (every hop rides the real strict claim path):

  L1 = W1 x X^T      claim: model-bound + provenanced, node-verified
                     at settlement the node commits LN_v2(L1) — the
                     DEF-433 v2 / DEF-434 certified LayerNorm — alongside
                     identity/relu/transpose/softmax
  N  = LN_v2(L1)     THE HOP UNDER TEST: the client computes the SAME exact
                     integer law via its Python mirror and registers N as
                     the derived model of the next claim
  C  = N x X2^T      claim: chain_a_parent = cid(L1), chain_a_op = layernorm
                     — the node RE-DERIVES layernorm(verified L1) and the
                     client's bytes must match or the claim is refused

THE PROBES:
  P-a  ONE element of N perturbed, declared as layernorm -> 400 MISMATCH
  P-b  N declared under RELU (op confusion)              -> 400 MISMATCH
  P-c  the DEGENERATE named status: the mirror's layernorm_row_degenerate
       check is asserted FALSE on every consumed row (a zero LN output is
       the degenerate marker, never an ordinary normalization result)

Honest scope (stated in the receipt): this is an INFERENCE CHAIN consuming
the certified LayerNorm through the node-enforced claim path — NOT yet a
complete trained-transformer experiment (gamma/beta affine parameters and
the full transformer op set — GELU/RMSNorm/rotary — remain open, each to
state its integer law first).

P18 QUALIFICATION (DEF-435 / CA-R409, the axis law): the "layernorm" op this
experiment consumes is ROW-wise. In the claim convention (A = weights:
features x inputs; B = data: inputs x samples) a row of L1 = W1 x X^T is ONE
FEATURE ACROSS THE BATCH, so this hop normalizes each feature over the batch
(a batch-normalization shape) — NOT each sample's feature vector. The
experiment remains a valid chain-integrity demonstration of the row-wise op;
the conventional per-sample model LayerNorm is "layernorm_sample" /
"layernorm_sample_affine", consumed by multilayer_inference_experiment.py.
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
from p12_demand_experiment import model_cid_py, dataset_cid_py
from complete_model_v2 import content_cid_py
import provenance  # CA-R404

N = 65
FULL = N ** 3
HALF = (P - 1) // 2


def signed(v):
    return v if v <= HALF else v - P


def fd(a, b):
    return a // b


def layernorm_row_v2(s):
    """the certified law, exact integers — the mirror of usefulchain.hpp."""
    n = len(s)
    tot = sum(s)
    mu = fd(2 * tot + n, 2 * n)
    d = [x - mu for x in s]
    DOMAIN = 1 << 32
    # DEGENERATE tests the INPUTS s_i (|s_i| >= 2^32) — the C++ law tests inputs, NOT deltas
    # (an in-domain row with a large spread may have |delta| >= 2^32 and is still computed).
    if any(abs(x) >= DOMAIN for x in s):
        return [0] * n, True
    den = sum(x * x for x in d) + n
    r_arg = n * den * (1 << 32)
    r = r_arg
    while True:
        nxt = (r + r_arg // r) // 2
        if nxt >= r:
            break
        r = nxt
    return ([fd(2 * (1 << 15) * x * (n << 16) + r, 2 * r) for x in d], False)


def layernorm_mat(c_hex):
    """the certified LayerNorm over the whole matrix, row-wise (the mirror)."""
    mat = hex_to_mat(c_hex, N)
    out = bytearray()
    degenerate_any = False
    for i in range(N):
        row = [signed(mat[i][j]) for j in range(N)]
        outs, deg = layernorm_row_v2(row)
        degenerate_any = degenerate_any or deg
        for v in outs:
            out += (v % P).to_bytes(32, "little")
    return out.hex(), degenerate_any


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", default="http://localhost:33233")
    ap.add_argument("--node-log", default="node.log")
    ap.add_argument("--receipt", default="receipts/receipt_layernorm_chain.json")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--node-bin", default="")
    ap.add_argument("--node-cmd", default="")
    ap.add_argument("--build-type", default="MinSizeRel")
    args = ap.parse_args()
    n = N

    print("== [1/4] node handshake (strict + exact; the LN-consuming chain) ==")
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
                return json.loads(rb)
            if time.time() - t0 > max_wait:
                raise SystemExit(f"FATAL: rate-limited too long on {path}")
            print(f"      rate-limited (429) on {path} - waiting 30s")
            time.sleep(30)

    def submit_retry(body_json, what=""):
        while True:
            sth, rb = node.post_raw("/submit_gemm", body_json)
            if sth != 429:
                return sth, json.loads(rb)
            print(f"      rate-limited (429) on {what} — waiting 30s")
            time.sleep(30)

    print("== [2/4] the workload: trained weights x a real batch ==")
    from hsma_inference_settlement_experiment import build_model_full
    (W1q, _, _, _, Xte65, _, _) = build_model_full()
    a_int = W1q[:N, :N].astype(np.int64)
    a_hex = mat_to_hex(a_int)
    araw = bytes.fromhex(a_hex)
    b1_hex = mat_to_hex(Xte65[:N].T)     # the parent's batch
    b2_hex = mat_to_hex(Xte65[N:2 * N].T)  # the child's batch (fresh content)
    mcid = reg_retry("/register_model", json.dumps({"n": N, "weights": a_hex}))["model_cid"]
    if mcid != model_cid_py(N, araw):
        raise SystemExit("FATAL: model mirror mismatch")
    dcid1 = reg_retry("/register_dataset", json.dumps({"n": N, "batches": [b1_hex]}))["dataset_cid"]
    dcid2 = reg_retry("/register_dataset", json.dumps({"n": N, "batches": [b2_hex]}))["dataset_cid"]

    print("== [3/4] the PARENT claim (L1) settles and commits LN_v2(L1) ==")
    ic1 = hashlib.sha256(araw + bytes.fromhex(b1_hex)).digest()
    st1, rj1 = submit_retry(json.dumps({"n": N, "a": a_hex, "b": b1_hex,
                                        "model_cid": mcid, "dataset_cid": dcid1,
                                        "batch_index": 0}), "L1")
    wid1 = rj1.get("work_id")
    print(f"   L1 -> HTTP {st1} work_id={wid1}")
    res1, _ = poll_result(node, wid1, timeout_s=900)
    l1_ok = res1.get("verified") is True and res1.get("status") == "DONE"
    c1_hex = res1.get("result") if l1_ok else None
    c1 = hex_to_mat(c1_hex, N) if l1_ok else None
    cref = independent_gemm_modp(a_int, hex_to_mat(b1_hex, N), N)
    mirror1 = sum(1 for i in range(N) for j in range(N)
                  if c1[i][j] == cref[i][j]) if l1_ok else 0
    print(f"   L1 verified={l1_ok} mirror={mirror1}/{N*N}")

    # THE HOP: the client's certified-LayerNorm mirror over the NODE-VERIFIED L1
    ln_hex, ln_degenerate = layernorm_mat(c1_hex) if l1_ok else ("", True)
    if ln_degenerate:
        raise SystemExit("FATAL: the parent rows hit the DEGENERATE marker — "
                         "a zero LN output is not an ordinary normalization result (named status)")
    parent_cid = content_cid_py(N, ic1)
    print(f"   LN_v2(L1) computed by the mirror (degenerate={ln_degenerate}); "
          f"parent cid {parent_cid[:14]}...")

    def child_body(a_bytes_hex, op):
        ca_raw = bytes.fromhex(a_bytes_hex)
        mc = reg_retry("/register_model", json.dumps({"n": N, "weights": a_bytes_hex}))["model_cid"]
        db = reg_retry("/register_dataset", json.dumps({"n": N, "batches": [b2_hex]}))["dataset_cid"]
        return json.dumps({"n": N, "a": a_bytes_hex, "b": b2_hex,
                           "model_cid": mc, "dataset_cid": db, "batch_index": 0,
                           "chain_a_parent": parent_cid, "chain_a_op": op}), ca_raw

    print("== [4/4] the CHILD consumes the node-committed LN output ==")
    time.sleep(6.5)
    body_ok, _ = child_body(ln_hex, "layernorm")
    st_ok, rj_ok = submit_retry(body_ok, "LN child")
    wid2 = rj_ok.get("work_id")
    print(f"   LN child -> HTTP {st_ok} work_id={wid2}")
    res2, _ = poll_result(node, wid2, timeout_s=900) if wid2 else ({}, 0)
    child_ok = res2.get("verified") is True and res2.get("status") == "DONE"
    # the child's result must equal N x X2^T where N is the MIRROR's LN bytes
    c2 = hex_to_mat(res2.get("result"), N) if child_ok else None
    cref2 = independent_gemm_modp(hex_to_mat(ln_hex, N), hex_to_mat(b2_hex, N), N)
    mirror2 = sum(1 for i in range(N) for j in range(N)
                  if c2[i][j] == cref2[i][j]) if child_ok else 0
    print(f"   LN child verified={child_ok} mirror={mirror2}/{N*N}")

    print("== probes: perturbed LN / op confusion / degenerate status ==")
    time.sleep(6.5)
    # P-a: ONE element of the LN output perturbed -> 400 MISMATCH. The
    # perturbation must stay CANONICAL: negative LN outputs are encoded as
    # p - |v| (~2^255), and flipping a bit there can exceed p — refused at
    # the canonical gate instead of the CHAIN gate. The probe picks a SMALL
    # POSITIVE element and flips its lowest bit (value +-1, still canonical):
    # the claim then dies at the DEF-433 chain law, which is the layer under
    # test.
    tam = bytearray(bytes.fromhex(ln_hex))
    tam_idx = None
    for e in range(N * N):
        v = int.from_bytes(tam[e * 32:(e + 1) * 32], "little")
        if 0 < v < HALF and v < (1 << 32):
            tam[e * 32] ^= 1          # flip the low bit: v ± 1, canonical stays
            tam_idx = e
            break
    assert tam_idx is not None, "no small positive LN element found (unexpected)"
    body_a, _ = child_body(bytes(tam).hex(), "layernorm")
    st_a, rj_a = submit_retry(body_a, "perturbed LN")
    pa_ok = st_a == 400 and "chain_a" in (rj_a.get("error") or "")
    print(f"   P-a perturbed LN (element {tam_idx}, canonical-safe) -> HTTP {st_a} "
          f"({'MISMATCH named' if pa_ok else 'FAIL'}) error={str(rj_a.get('error'))[:120]}")
    time.sleep(6.5)
    # P-b: the TRUE LN bytes declared under RELU -> 400 (op confusion)
    body_b, _ = child_body(ln_hex, "relu")
    st_b, rj_b = submit_retry(body_b, "op confusion")
    pb_ok = st_b == 400 and "chain_a" in (rj_b.get("error") or "")
    print(f"   P-b LN declared as relu -> HTTP {st_b} ({'op confusion caught' if pb_ok else 'FAIL'})")

    f1 = l1_ok and mirror1 == N * N
    f2 = st_ok == 200 and wid2 is not None
    f3 = child_ok and mirror2 == N * N
    f4 = pa_ok and pb_ok
    f5 = (not ln_degenerate)
    gates = [
        ("G1 the parent claim verified 4225/4225 (the LN source is the node-verified L1)", f1),
        ("G2 the client's certified-LN bytes were ADMITTED as the child's derivation edge "
         "(the node re-derived layernorm(verified L1) at the door)", f2),
        ("G3 the LN-consuming child verified with the 4225/4225 mirror over (LN(L1), X2)", f3),
        ("G4 the probes hold: one-element-perturbed LN and relu-where-layernorm both 400", f4),
        ("G5 the DEGENERATE named status asserted FALSE on every consumed row "
         "(zero output = the degenerate marker, never a normalization result)", f5),
    ]
    ok = all(v for _, v in gates)
    prov = provenance.collect(repo=args.repo, node_bin=args.node_bin,
                              build_type=args.build_type, node_cmd=args.node_cmd,
                              experiment_cmd=" ".join(sys.argv))
    provenance.guard(prov)
    receipt = {
        "experiment": "hsma_p17_layernorm_chain",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "node": args.node, "software_commit": prov["git_commit"],
        "policy": "strict; shape law exact",
        "milestone": "P17-A (the external audit's first priority): the certified LayerNorm "
                     "(DEF-433 v2 / DEF-434, the CONVENTIONAL algebra) CONSUMED by an actual "
                     "inference chain — the node commits layernorm(verified L1) at settlement, "
                     "the client derives the same bytes via the exact integer mirror, and the "
                     "child claim's chain edge re-derives them at the door",
        "chain": ["L1 = W1 x X^T (claim, model-bound, provenanced, node-verified)",
                  "N = LN_v2(L1) (the DEF-433 v2 certified LayerNorm — node-committed at "
                  "settlement; the client's mirror bytes must equal the node's or the child "
                  "is refused)",
                  "C = N x X2^T (claim: chain_a_parent = cid(L1), chain_a_op = LAYERNORM — "
                  "node-enforced; verified with the 4225/4225 mirror)"],
        "claims": {"parent_L1": {"work_id": wid1, "verified": l1_ok, "mirror": f"{mirror1}/{N*N}"},
                   "LN_child_C": {"work_id": wid2, "http": st_ok, "verified": child_ok,
                                  "mirror": f"{mirror2}/{N*N}"}},
        "probes": {"perturbed_LN": {"http": st_a, "rejected": pa_ok},
                   "op_confusion_relu": {"http": st_b, "rejected": pb_ok}},
        "degenerate_status": {"asserted_false_on_consumed_rows": not ln_degenerate,
                              "law": "a zero LN output is the DEGENERATE marker "
                                     "(out-of-domain row), never an ordinary normalization result"},
        "gates": [{"gate": g[0], "pass": g[1]} for g in gates],
        "verdict": ("P17-A VERIFIED: the certified LayerNorm is CONSUMED by an actual "
                    "inference chain — the node re-derived the client's exact LN bytes from "
                    "the verified parent at the admission door, the child settled and its "
                    "own result matched the 4225/4225 mirror, and the perturbed/op-confusion "
                    "probes were refused. The affine-free LN hop is now chain-enforced."
                    if ok else "VERDICT: FAIL/PARTIAL — the failing gates above ARE the honest gaps"),
        "honest_scope": {
            "what_this_proves": "the corrected conventional LayerNorm is a chain-enforced hop: "
                                "derived by the node from the verified parent, consumed by the "
                                "next claim, with degenerate rows named and probes refused",
            "what_this_does_NOT_prove": "a complete TRAINED-transformer experiment (gamma/beta "
                                        "affine parameters and GELU/RMSNorm/rotary remain open, "
                                        "each to state its integer law first); two physical "
                                        "machines; cross-node once-only settlement",
            "scope": "ONE solo node, strict policy",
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
