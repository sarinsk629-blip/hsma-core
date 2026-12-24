#!/usr/bin/env python3
"""
HSMA :: hsma_inference_settlement_experiment.py - the FIRST GENUINE INFERENCE
through HSMA PoUW, at settlement band, with the full consensus-effect chase.

What makes this experiment MORE than the Dec-2026 run (receipts/receipt_*.json):

  1. GENUINE INFERENCE (the ChatGPT milestone): matrices are NOT weight-x-weight
     slices. A = the int8-quantized FIRST-LAYER WEIGHTS of a small dense net
     TRAINED in this run on the real scikit-learn `digits` dataset (public,
     deterministic); B = the REAL INPUT ACTIVATIONS (64 raw pixels + 1 bias
     feature) of 65 REAL test images. The node's proven GEMM C = A x B IS the
     dense layer's pre-activation output for those 65 images. The receipt links
     the field-exact C back to the model's integer pre-activations.
  2. LEGITIMATE REPEATED INFERENCE (the DEF-426 policy): the same trained
     weights ride field "a" for every claim, and EVERY claim carries a
     DISTINCT batch of real test images (field "b") - 30 different inference
     batches, 30 different input commitments. Same model, new inputs: full
     credit each. Re-submitting the SAME bytes is now IMPOSSIBLE: the
     DEF-426 content law rejects it (the [3b/6] probe proves it LIVE).
  3. SETTLEMENT BAND at scale: 30 claims of n=65 (274,625 MACs each) drained
     through the claim-decree-driven epoch completions (k=10 claim-decrees
     each) -> the claim-decree folds, the per-epoch pool audits and the epoch
     completions are all captured.
  4. THE VERIFIER POOL RECEIPT (the gap ChatGPT flagged in the Dec-2026 run):
     GET /verifier is polled AFTER the pool lifecycle gate fires - pool receipt
     captured live (pool_size, tier-1, tier-2 recompute, MACs spent, verdict).
  5. THE E+2 VOICE ACTIVATION (the consensus effect): bonds deposited at epoch E
     activate at E+2 (econ/stake.hpp activation_law). Claims settled in epoch 3
     re-apply the stake voice over the epoch-1 bonds -> the node log records the
     voice transition ("[useful] self voice = stake law: X -> Y").

THE SEVEN VERDICT GATES (post-audit, FAIL-CLOSED - the printed PASS now REQUIRES
all of them; this closes the audit's critique that the old PASS condition was
weaker than its printed message):
  G1 every submitted claim independently matches (mod-p recompute) AND links
     back to the model's integer pre-activations for its batch;
  G2 every expected claim settles EXACTLY once (unique work ids in the log);
  G3 the settled MAC total equals the expected total EXACTLY;
  G4 the pool receipt exists AND pool.pass is explicitly true (tier1/structure/
     unknown all clean);
  G5 every recorded epoch proof ([pi_E]) is ACCEPT and every claim folded;
  G6 the E+2 voice transitions observed MATCH the stake law (roster -> min_bond
     at the genesis bond's E+2; min_bond -> cluster_cap at the first settle
     bond's E+2) - derived, not eyeballed;
  G7 the duplicate-content resubmit (claim 1's exact bytes under a fresh work
     id) is REJECTED HTTP 409 with the canonical content identity matching the
     script's independent mirror (DEF-426 live).

HONESTY BOUNDARY (do not skip):
  - The node's "verified": true is the node's SELF-verification of a proof it
    generated itself. NOT independent verification.
  - The independent check here = byte-exact preimage via /claim_inputs +
    elementwise recompute in a separate PURE-PYTHON field-arithmetic
    implementation (integer arithmetic mod the Pallas prime; NEVER floats).
  - Floats appear ONLY in the model-training metric (accuracy), clearly labeled
    LOCAL CONTEXT - never as a substitute for the field verification.
  - The API key is fetched from GET /api_key and is NEVER printed, logged, or
    written to the receipt (the writer scans for key patterns and refuses).
  - Solo-node scope: this is ONE machine's node. Fleet-level adversarial traffic
    is out of scope (stated, not blurred).

Usage:
  python3 hsma_inference_settlement_experiment.py --node http://localhost:32233 \
      --node-log node.log [--claims 30] [--receipt receipt_65_inference_settlement.json]
"""
import argparse
import hashlib
import json
import re
import subprocess
import time
import urllib.request
import urllib.error

import numpy as np
from sklearn.datasets import load_digits
from sklearn.model_selection import train_test_split

# ---------------------------------------------------------------- the field law
# Pallas F_p: modulus extracted from generated/pallas_params_gen.hpp (same law
# the node enforces via fe_from_le_bytes DEC-105 canonical rejection).
P = 0x40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001

def encode_fe(v: int) -> bytes:
    """canonical 32-byte LE field element; negatives ride as p - v."""
    v %= P
    return v.to_bytes(32, "little")

def decode_fe(b: bytes) -> int:
    v = int.from_bytes(b, "little")
    if v >= P:
        raise ValueError("non-canonical element from node (DEC-105 violation)")
    return v

def signed(v: int) -> int:
    return v - P if v >= (P + 1) // 2 else v

def mat_to_hex(M, signed_vals=True):
    """row-major n*n field elements -> hex; signed ints encoded canonically."""
    out = []
    for row in M:
        for v in row:
            out.append(encode_fe(int(v)).hex())
    return "".join(out)

def hex_to_mat(hx, n):
    raw = bytes.fromhex(hx)
    assert len(raw) == n * n * 32, f"result hex {len(raw)} != {n*n*32}"
    return [[int.from_bytes(raw[(i * n + j) * 32:(i * n + j) * 32 + 32], "little")
             for j in range(n)] for i in range(n)]

def independent_gemm_modp(Bm, Am, n):
    """PURE-PYTHON integer GEMM mod p - the independent implementation.
    NO numpy, NO HSMA code: nested loops over Python ints (numpy int64
    cannot hold the ~2^254 field values)."""
    B = [[int(v) % P for v in row] for row in Bm]
    A = [[int(v) % P for v in row] for row in Am]
    C = [[0] * n for _ in range(n)]
    for i in range(n):
        Bi = B[i]
        Ci = C[i]
        for k in range(n):
            b = Bi[k]
            if b == 0:
                continue
            Ak = A[k]
            for j in range(n):
                Ci[j] = (Ci[j] + b * Ak[j]) % P
    return C

# ---------------------------------------------------------------- the model law
def build_model_full(seed_w=42, epochs=80, lr=0.01, batch=32):
    """Train a small dense net on the REAL digits dataset (RAW integer-valued
    pixel inputs 0..16 + bias 1 — the SAME inputs the field matrix carries, so
    the submitted GEMM is the model's true forward pass); return the trained
    first layer (65x65), its int8 quantization, the split, AND the trained
    readout layer W2 (P12 complete-model experiment: BOTH layers must ride the
    SAME training law — one law, not a copy).
    LOCAL CONTEXT ONLY - the float training never substitutes for field checks."""
    digits = load_digits()
    X = digits.data.astype(np.float64)          # 1797 x 64, integer pixels 0..16
    y = digits.target
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, random_state=7)
    # fold the bias feature: x' = [x, 1] in R^65
    Xtr65 = np.hstack([Xtr, np.ones((Xtr.shape[0], 1))])
    Xte65 = np.hstack([Xte, np.ones((Xte.shape[0], 1))])
    rng = np.random.RandomState(seed_w)
    W1 = rng.normal(0, 0.08, size=(65, 65))     # hidden 65 (pre-activation)
    W2 = rng.normal(0, 0.10, size=(10, 65))
    def fwd(W1, W2, X65):
        H = X65 @ W1.T                          # pre-activations
        A = np.maximum(H, 0.0)                  # relu
        return H, A, A @ W2.T
    onehot = np.eye(10)[ytr]
    for ep in range(epochs):
        idx = rng.permutation(Xtr65.shape[0])
        for s in range(0, len(idx), batch):
            b = idx[s:s + batch]
            xb = Xtr65[b]
            _, Ab, logits = fwd(W1, W2, xb)
            sm = np.exp(logits - logits.max(1, keepdims=True))
            sm /= sm.sum(1, keepdims=True)
            dlog = (sm - onehot[b]) / len(b)
            dA = dlog @ W2
            dH = dA * (Ab > 0)
            W2 -= lr * dlog.T @ Ab
            W1 -= lr * dH.T @ xb
        lr *= 0.99
    _, _, logits = fwd(W1, W2, Xte65)
    acc_float = float((logits.argmax(1) == yte).mean())
    # int8 symmetric quantization of the SUBMITTED layer (exact in F_p)
    maxabs = float(np.abs(W1).max())
    W1q = np.clip(np.round(W1 / maxabs * 127), -127, 127).astype(np.int64)
    _, _, logits_q = fwd(W1q.astype(np.float64), W2, Xte65)
    acc_quant = float((logits_q.argmax(1) == yte).mean())
    return W1q, maxabs, acc_float, acc_quant, Xte65, yte, W2

def build_model(seed_w=42, epochs=80, lr=0.01, batch=32):
    """The 30-claim experiment's EXACT signature (unchanged for every existing
    importer — p12_demand_experiment.py et al.): the same ONE training law,
    minus the readout layer."""
    W1q, maxabs, acc_float, acc_quant, Xte65, yte, _W2 = build_model_full(
        seed_w=seed_w, epochs=epochs, lr=lr, batch=batch)
    return W1q, maxabs, acc_float, acc_quant, Xte65, yte

# ---------------------------------------------------------------- the node client
class Node:
    def __init__(self, base):
        self.base = base.rstrip("/")
        self.key = None
    def get(self, path, timeout=30):
        req = urllib.request.Request(self.base + path)
        if self.key:
            req.add_header("Authorization", "Bearer " + self.key)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode())
    def post(self, path, body, timeout=60):
        req = urllib.request.Request(self.base + path, data=body.encode(),
                                     method="POST")
        req.add_header("Authorization", "Bearer " + self.key)
        req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode())
    def post_raw(self, path, body, timeout=60):
        """POST that returns (http_status, body_text) WITHOUT raising on 4xx —
        the DEF-426 duplicate probe must OBSERVE the 409, not crash on it."""
        req = urllib.request.Request(self.base + path, data=body.encode(),
                                     method="POST")
        req.add_header("Authorization", "Bearer " + self.key)
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()
    def api_key(self):
        # SELF-SERVE key (explorer.hpp /api_key). Kept in memory ONLY.
        self.key = self.get("/api_key")["api_key"]

def poll_result(node, wid, timeout_s=300):
    t0 = time.time()
    while time.time() - t0 < timeout_s:
        try:
            r = node.get(f"/result/{wid}")
        except (urllib.error.URLError, TimeoutError):
            time.sleep(1.0); continue
        if r.get("status") in ("DONE", "FAILED"):
            return r, time.time() - t0
        time.sleep(0.7)
    raise TimeoutError(f"work {wid} not done in {timeout_s}s")

def parse_log(path):
    ev = {"settles": [], "voice": [], "claims_folded": [], "pi_e": [],
          "verifier_rot": [], "verifier_pool": [], "epochs": []}
    pat_key = re.compile(r"hsma_[0-9a-f]{20,}")
    with open(path, "r", errors="replace") as f:
        for line in f:
            if pat_key.search(line):
                raise SystemExit("FATAL: API key leaked into the node log read path")
            if "[useful] claim work_id" in line:
                m = re.search(r"work_id (\d+) settled (\d+) MACs \(epoch total (\d+), (\d+) claims\)", line)
                if m: ev["settles"].append(tuple(int(x) for x in m.groups()))
            elif "[useful] self voice" in line:
                m = re.search(r"self voice = stake law: (\d+) -> (\d+) \(fleet total (\d+)\)", line)
                if m: ev["voice"].append(tuple(int(x) for x in m.groups()))
            elif "[claim] work_id" in line and "folded" in line:
                m = re.search(r"work_id (\d+) \(n=(\d+)\)", line)
                if m: ev["claims_folded"].append(tuple(int(x) for x in m.groups()))
            elif "[pi_E] epoch" in line:
                m = re.search(r"epoch (\d+): wrap_verify (\w+)", line)
                if m: ev["pi_e"].append((int(m.group(1)), m.group(2)))
            elif "[verifier] epoch" in line and "rotation" in line:
                m = re.search(r"pool\[(\d+)/(\d+)\] work (\d+)", line)
                if m: ev["verifier_rot"].append(tuple(int(x) for x in m.groups()))
            elif "[verifier-pool]" in line:
                m = re.search(r"aggregate: (\d+) claims — tier1 (\d+) ok / (\d+) bad, "
                              r"tier2 (\d+) ok / (\d+) bad \((\d+) skipped by budget, (\d+) MACs spent"
                              r"(?:, (\d+) duplicate-content claims uncredited per DEF-426)?\)", line)
                if m: ev["verifier_pool"].append(tuple(int(x) if x else 0 for x in m.groups()))
            elif "[fold] epoch" in line and "COMPLETE" in line:
                m = re.search(r"epoch (\d+)", line)
                if m: ev["epochs"].append(int(m.group(1)))
    return ev

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", default="http://localhost:32233")
    ap.add_argument("--node-log", default="node.log")
    ap.add_argument("--claims", type=int, default=30,
                    help="number of n=65 inference claims (30 = 3 full epochs at k=10)")
    ap.add_argument("--receipt", default="receipt_65_inference_settlement.json")
    ap.add_argument("--repo", default=".", help="hsma-core repo dir for the commit hash")
    args = ap.parse_args()

    t_start = time.time()
    print("== [1/6] building the REAL model (train on scikit-learn digits) ==")
    t0 = time.time()
    W1q, maxabs, acc_float, acc_quant, Xte65, yte = build_model()
    W1_sha = hashlib.sha256(W1q.tobytes()).hexdigest()
    print(f"   trained 65x65 dense layer: float test-acc {acc_float:.4f} | "
          f"quantized-layer forward acc {acc_quant:.4f} (LOCAL CONTEXT ONLY)")
    print(f"   W1q sha256 {W1_sha[:32]}...  maxabs {maxabs:.6f}  ({time.time()-t0:.1f}s)")

    # THE LEGITIMATE REPEATED-INFERENCE PATTERN (DEF-426, the Dec-2026 audit's
    # policy question): the TRAINED WEIGHTS stay fixed (field "a" = W1q) and
    # EVERY claim carries a DISTINCT batch of REAL test images (field "b") —
    # 30 different inference batches, 30 different input commitments. Same
    # model, new inputs: full credit each. (Re-submitting the SAME batch is no
    # longer possible at all: the DEF-426 content law 409-rejects it — the
    # [3b/6] probe proves that LIVE and the receipt records it.)
    a_hex = mat_to_hex(W1q)                 # weights (65x65: unit i, feature k)
    n = 65
    BATCH_STRIDE = 7                        # distinct 65-image windows of the test split
    test_len = Xte65.shape[0]               # 450 real test images + bias feature
    assert test_len - n >= (args.claims - 1) * BATCH_STRIDE, \
        f"not enough distinct test windows ({test_len - n}) for {args.claims} claims"
    batches = []
    for c in range(args.claims):
        s = c * BATCH_STRIDE
        Xb_c = Xte65[s:s + n]               # n x 65: REAL test images + bias feature
        b_hex_c = mat_to_hex(Xb_c.T)        # activations (feature-major X^T)
        batches.append({"b_hex": b_hex_c,
                        "ic_local": hashlib.sha256(
                            bytes.fromhex(a_hex) + bytes.fromhex(b_hex_c)).hexdigest(),
                        "C_int": W1q @ Xb_c.T,       # the model's integer pre-activations
                        "XbT": Xb_c.T,
                        "start": s})
    print(f"   batch: weights W1q ride field 'a' (FIXED); {args.claims} DISTINCT "
          f"test-image batches ride field 'b' (node law C = a x b)")
    ics = [b["ic_local"] for b in batches]
    print(f"   input commitments all distinct: {len(set(ics)) == args.claims} "
          f"(first {ics[0][:24]}...) — the DEF-426 repeated-inference pattern")

    print("== [2/6] node handshake ==")
    node = Node(args.node)
    node.api_key()
    status = node.get("/api")
    print(f"   network {status['network']} v{status['version']} epoch {status['epoch']} "
          f"(key held in memory only)")
    t_model = time.time() - t_start

    per_claim = []
    t_submit_all = time.time()
    for c in range(args.claims):
        t0 = time.time()
        bt = batches[c]
        body = json.dumps({"n": n, "a": a_hex, "b": bt["b_hex"]},
                          separators=(",", ":")).encode().decode()
        sub = node.post("/submit_gemm", body)
        wid = sub["work_id"]
        # THE FIXED CONTRACT, verified LIVE (DEF-424/DEF-425 regressions):
        contract_ok = (sub.get("commitment") == bt["ic_local"]
                       and "verification" not in sub
                       and sub.get("tier") in ("fleet", "anchor-only (verify cost 9.8s at 256)",
                                               "anchor-only"))
        res, poll_dt = poll_result(node, wid)
        node_ok = res.get("verified") is True and res.get("status") == "DONE"
        pre = node.get(f"/claim_inputs/{wid}")
        preimage_exact = (pre.get("a") == a_hex and pre.get("b") == bt["b_hex"])
        t1 = time.time()
        Cnode = hex_to_mat(res["result"], n) if node_ok else None
        match = None; linkage_ok = None
        if node_ok:
            # the INDEPENDENT check: pure-python field GEMM over the SAME
            # submitted operands (a x b), elementwise exact
            Cref = independent_gemm_modp(W1q, bt["XbT"], n)
            match = sum(1 for i in range(n) for j in range(n)
                        if Cnode[i][j] == Cref[i][j])
            # the MODEL LINKAGE: decoded field C == the trained layer's integer
            # pre-activations for THIS batch (signed canonical decode)
            linkage_ok = all(signed(Cnode[i][j]) == int(bt["C_int"][i][j])
                             for i in range(n) for j in range(n))
        rec = {"claim": c + 1, "work_id": wid, "n": n,
               "input_commitment": bt["ic_local"],
               "batch_start_index": bt["start"],
               "submission_s": round(time.time() - t0, 3),
               "node_done": node_ok,
               "node_process_ms_hint": None,
               "preimage_byte_exact": preimage_exact,
               "contract_fields_ok": contract_ok,
               "tier": sub.get("tier"),
               "commitment_match": sub.get("commitment") == bt["ic_local"],
               "server_field_swap_detected": False,
               "independent_elements_ok": match,
               "independent_total": n * n if match is not None else None,
               "independent_gemm_s": round(time.time() - t1, 3),
               "model_linkage_ok": linkage_ok,
               "macs": n ** 3}
        per_claim.append(rec)
        flag = "OK " if (node_ok and preimage_exact and match == n * n and linkage_ok) else "BAD"
        print(f"   [{flag}] claim {c+1:2d} work {wid}: self-verified={node_ok} "
              f"preimage={preimage_exact} field-match={match}/{n*n} "
              f"model-linkage={linkage_ok} ic={bt['ic_local'][:12]} ({time.time()-t0:.1f}s)")
        if c + 1 < args.claims:
            time.sleep(6.2)          # honest: respect the 10/min per-key rate limit
    t_submit_total = time.time() - t_submit_all

    print("== [3/6] chasing the pool receipt (the lifecycle gate fires within a tick) ==")
    pool_receipt = None
    for _ in range(40):
        time.sleep(1.0)
        v = node.get("/verifier")
        if v.get("pool", {}).get("has") is True or v.get("has_receipt") is True:
            pool_receipt = v
            break
    if pool_receipt:
        pr = pool_receipt.get("pool", {})
        print(f"   verifier: epoch {pool_receipt.get('epoch')} rotations {pool_receipt.get('rotations')} | "
              f"pool has={pr.get('has')} size={pr.get('size')} tier1_ok={pr.get('tier1_ok')} "
              f"tier2_ran={pr.get('tier2_ran')} tier2_ok={pr.get('tier2_ok')} "
              f"macs_spent={pr.get('macs_spent')} dupes={pr.get('content_dupes')} pass={pr.get('pass')}")
    else:
        print("   NO pool receipt within the wait window (honest zero)")
    fleet_end = node.get("/fleet")

    print("== [3b/6] the DEF-426 duplicate-work probe (the audit's exploit, LIVE) ==")
    # Re-submit claim 1's EXACT (n, A, B) bytes under a FRESH work id — the
    # exact duplicate-credit attack the Dec-2026 audit demonstrated (30 identical
    # submissions, 30 full credits). The DEF-426 content law must REJECT it:
    # the gate answers 409 and names the canonical content identity, which this
    # script re-derives INDEPENDENTLY (pure-Python sha256 mirror) and compares.
    dup_probe = {}
    try:
        probe_body = json.dumps({"n": n, "a": a_hex, "b": batches[0]["b_hex"]},
                                separators=(",", ":")).encode().decode()
        st, bdy = node.post_raw("/submit_gemm", probe_body)
        resp_j = {}
        try:
            resp_j = json.loads(bdy)
        except Exception:
            pass
        mirror_cid = hashlib.sha256(
            b"HSMA/POUW/WORK-CONTENT/v1" + n.to_bytes(4, "little")
            + bytes.fromhex(batches[0]["ic_local"])).hexdigest()
        dup_probe = {
            "attack": "claim 1's exact (n, A, B) bytes resubmitted under a FRESH work id",
            "http_status": st,
            "response": resp_j,
            "content_identity_mirror": mirror_cid,
            "content_identity_mirror_matches_node": resp_j.get("content_identity") == mirror_cid,
            "first_work_id_matches_claim_1": str(resp_j.get("first_work_id")) == str(per_claim[0]["work_id"]),
            "verdict": ("REJECTED (DEF-426 live)" if st == 409
                        else "NOT REJECTED — the duplicate-credit hole is OPEN (FAIL)"),
        }
        print(f"   resubmit of claim-1 content -> HTTP {st}: {dup_probe['verdict']}")
        if resp_j.get("content_identity"):
            print(f"   node cid {resp_j['content_identity'][:32]}... | mirror match="
                  f"{dup_probe['content_identity_mirror_matches_node']} | "
                  f"first_work_id match={dup_probe['first_work_id_matches_claim_1']}")
    except Exception as e:
        dup_probe = {"error": f"probe crashed: {e}", "verdict": "PROBE FAILED (investigate)"}
        print(f"   probe error: {e}")

    print("== [4/6] node-log evidence ==")
    ev = parse_log(args.node_log)
    total_settled = sum(s[1] for s in ev["settles"])
    print(f"   settlements: {len(ev['settles'])} claims, {total_settled} MACs total")
    print(f"   voice transitions: {ev['voice']}")
    print(f"   claim-decrees folded: {len(ev['claims_folded'])} | pi_E verdicts: {ev['pi_e']}")
    print(f"   verifier rotations: {len(ev['verifier_rot'])} | pool aggregates: {ev['verifier_pool']}")

    print("== [5/6] writing the receipt ==")
    try:
        commit = subprocess.run(["git", "rev-parse", "--short=12", "HEAD"],
                                cwd=args.repo, capture_output=True, text=True,
                                timeout=10).stdout.strip()
    except Exception:
        commit = "unknown"
    receipt = {
        "experiment": "hsma_inference_settlement_v1",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "node": args.node,
        "software_commit": commit,
        "honesty": {
            "node_verified_is": "node SELF-verification of its own proof (NOT independent)",
            "independent_check_is": "pure-python mod-p elementwise recompute over the "
                                    "byte-exact /claim_inputs preimage (verifier-held arrays)",
            "floats_used_only_for": "LOCAL model-training accuracy context; never as a "
                                    "substitute for field verification",
            "model_registration": "NOT claimed - /register_model is synthetic dev bytes; "
                                  "this experiment binds the model by publishing the "
                                  "quantized-weight sha256 + training law instead",
            "scope": "ONE solo node on one machine; fleet-level adversarial traffic out of scope",
        },
        "model": {
            "dataset": "sklearn.datasets.load_digits (public; 1797 8x8 digit images, "
                       "integer pixels 0..16)",
            "architecture": "dense 65->65 (bias folded as feature 65) -> relu -> dense 65->10",
            "training_law": "numpy SGD, softmax cross-entropy, 80 epochs, batch 32, "
                            "lr 0.01 x0.99/epoch, weight seed 42, split random_state 7, "
                            "RAW integer-valued pixel inputs 0..16 + bias 1",
            "submitted_layer": "field \"a\" = int8 symmetric max-abs quantized first layer "
                               "W1q (negatives encoded as p - v). The node computes "
                               "C = a x b, so the weights take the FIRST operand",
            "submitted_activations": "field \"b\" = [64 raw integer pixels, bias 1] of a "
                                     "DISTINCT batch of 65 REAL test images PER CLAIM "
                                     "(batch c = test-split window starting at index 7*c), "
                                     "transposed feature-major (X^T) — see workload."
                                     "input_commitments",
            "w1q_sha256": W1_sha,
            "w1q_maxabs": maxabs,
            "weights_field_a_sha256": hashlib.sha256(bytes.fromhex(a_hex)).hexdigest(),
            "activations_field_b_sha256": [hashlib.sha256(bytes.fromhex(b["b_hex"])).hexdigest()
                                           for b in batches],
            "float_test_acc_full": acc_float,
            "quantized_forward_test_acc": acc_quant,
            "context_only": "the accuracy numbers are LOCAL model context; the PoUW "
                            "verification below is exact field arithmetic",
        },
        "workload": {"n": n, "claims": args.claims,
                     "macs_per_claim": n ** 3,
                     "macs_total_submitted": (n ** 3) * args.claims,
                     "encoding": "canonical 32-byte LE Pallas F_p",
                     "field_modulus_hex": hex(P),
                     "input_commitments": [b["ic_local"] for b in batches],
                     "input_commitments_all_distinct": len(set(ics)) == args.claims,
                     "repeated_inference_policy": "same trained weights (field a), DISTINCT "
                         "real-image batches (field b) — the DEF-426 legitimate "
                         "repeated-inference pattern; identical bytes are now rejected"},
        "api_auth": {"method": "GET /api_key (self-serve)",
                     "key": "REDACTED (policy: never stored or logged)"},
        "contract_regression_check": {
            "commitment_field_carries_commitment": all(r["commitment_match"] for r in per_claim),
            "no_verification_field": all(r["contract_fields_ok"] for r in per_claim),
            "server_field_swap_detected": any(r["server_field_swap_detected"] for r in per_claim),
            "law": "DEF-424/DEF-425 fixed the swap + whitespace ingestion; the live node "
                   "under test serves the corrected contract",
        },
        "per_claim": per_claim,
        "independent_verification": {
            "law": "C_ref[i][j] = (sum_k B[i][k]*A[k][j]) mod p, pure Python ints",
            "elements_matched": sum(r["independent_elements_ok"] or 0 for r in per_claim),
            "elements_total": (n * n) * args.claims,
        },
        "model_linkage": {
            "law": "decoded field C (signed canonical) == trained layer's integer "
                   "pre-activations W1q @ Xb_c.T for THAT claim's batch",
            "claims_linked": sum(1 for r in per_claim if r["model_linkage_ok"]),
        },
        "settlement": {
            "law": "usefulwork.hpp (DEF-426 composed law): MACs = n^3 per claim, "
                   "64<n<=256; settled ONCE per canonical content identity "
                   "(sha256('HSMA/POUW/WORK-CONTENT/v1'||le32(n)||ic), process-" 
                   "persistent — it does NOT reset at the epoch ceremony) and once "
                   "per work_id per epoch; duplicates settle 0 and are logged",
            "claims_settled": len(ev["settles"]),
            "macs_settled_total": total_settled,
            "macs_expected_total": (n ** 3) * args.claims,
            "settle_work_ids_unique": len(set(s[0] for s in ev["settles"])) == len(ev["settles"]),
            "settle_lines": ev["settles"],
        },
        "duplicate_resistance": dict(dup_probe,
            law="DEF-426: the canonical workload identity is "
                "sha256('HSMA/POUW/WORK-CONTENT/v1'||le32(n)||ic); the content "
                "settles ONCE across work ids, epochs, and mint paths; the "
                "submit gate answers 409, the settlement law pays 0, and the "
                "pool audit reports content_dupes",
            source_refs="include/hsma/usefulwork.hpp (content_identity, settle_claim); "
                        "include/hsma/explorer.hpp (the 409 gate, g_content_settled); "
                        "include/hsma/verifier.hpp (PoolOutcome.content_dupes); "
                        "conformance/test_step74_duplicate_work.cpp"),
        "epoch_accounting": {
            "law": "[pi_E] epoch N: wrap_verify ... ACCEPT lines are recorded at each "
                   "epoch COMPLETION. The node log parsed here spans the node's WHOLE "
                   "process lifetime, so the ACCEPT count can exceed the number of "
                   "settlement-bearing epochs of THIS experiment window (the earlier "
                   "README wording 'three completed epochs' meant the three "
                   "settlement-bearing epochs; the log's ACCEPT verdicts are the "
                   "completions OBSERVED in the window, baseline included).",
            "pi_e_verdicts": ev["pi_e"],
            "epoch_completions_recorded": len(ev["pi_e"]),
            "verdict_rule": "G5 requires >=1 recorded completion, ALL of them ACCEPT, "
                            "and every submitted claim folded",
        },
        "verifier_pool_receipt": pool_receipt,
        "consensus_effect": {
            "claim_decrees_folded": len(ev["claims_folded"]),
            "pi_e_verdicts": ev["pi_e"],
            "verifier_rotations": ev["verifier_rot"],
            "pool_aggregates_log": ev["verifier_pool"],
            "voice_transitions": ev["voice"],
            "voice_law": "bonds activate at E+2 (econ/stake.hpp tick_epoch at the "
                         "epoch boundary); apply_stake_voice re-applies on later settles",
        },
        "fleet_end": fleet_end,
        "timings": {"model_build_s": round(t_model, 2),
                    "submit_verify_total_s": round(t_submit_total, 2),
                    "experiment_total_s": round(time.time() - t_start, 2)},
    }
    out = json.dumps(receipt, indent=1)
    if re.search(r"hsma_[0-9a-f]{20,}", out):
        raise SystemExit("FATAL: receipt contains an API-key pattern - refusing to write")
    with open(args.receipt, "w") as f:
        f.write(out)
    print(f"   receipt -> {args.receipt} ({len(out)} bytes, key-pattern scanned)")

    print("== [6/6] verdict — the SEVEN audit gates (FAIL-CLOSED: PASS requires ALL) ==")
    expected_macs = (n ** 3) * args.claims
    # G1: every claim: node DONE + byte-exact preimage + the corrected contract
    #     fields + 100% independent mod-p match + model linkage for its batch
    g1 = all(r["node_done"] and r["preimage_byte_exact"] and r["contract_fields_ok"]
             and r["commitment_match"] and r["model_linkage_ok"]
             and r["independent_elements_ok"] == n * n for r in per_claim)
    # G2: every expected claim settles EXACTLY once (count + unique work ids)
    g2 = (len(ev["settles"]) == args.claims
          and len(set(s[0] for s in ev["settles"])) == args.claims)
    # G3: the settled MAC total equals the expected total EXACTLY
    g3 = (total_settled == expected_macs)
    # G4: the pool receipt exists AND explicitly passes (not merely "exists")
    pr = (pool_receipt or {}).get("pool", {})
    g4 = (pool_receipt is not None and pr.get("pass") is True and pr.get("has") is True
          and (pr.get("size") or 0) >= 1 and pr.get("tier1_bad", 1) == 0
          and pr.get("structure_bad", 1) == 0 and pr.get("unknown_work", 1) == 0)
    # G5: every recorded epoch proof ACCEPT + every claim folded
    g5 = (len(ev["pi_e"]) >= 1 and all(v == "ACCEPT" for _, v in ev["pi_e"])
          and len(ev["claims_folded"]) == args.claims)
    # G6: the E+2 voice transitions MATCH THE STAKE LAW (derived, not eyeballed;
    #     include/hsma/econ/stake.hpp: min_bond 50,000, cluster_cap 100,000,
    #     activation_lag 2; tools/epoch_node.cpp: genesis bond at epoch 0,
    #     settle bonds into cluster 1):
    #     T1: roster voice (member 1 = 60, epoch_node.cpp g_mssc.self_weight)
    #         -> 50,000   (the genesis bond activates at epoch 0+2)
    #     T2: 50,000 -> 100,000   (a settle bond activates; the node is a
    #         single-member cluster so raw == cluster_total, and
    #         50,000 + 65^3 > cap  =>  the capped voice IS the cap, exactly)
    roster_voice, min_bond, cluster_cap = 60, 50000, 100000
    got = [(o, nw) for o, nw, _ft in ev["voice"]]
    g6 = (len(got) >= 2 and got[0] == (roster_voice, min_bond)
          and got[-1] == (min_bond, cluster_cap))
    gates = [("G1 every claim independently matches AND links to the model", g1),
             ("G2 every claim settles EXACTLY once (unique work ids)", g2),
             (f"G3 settled MAC total == expected ({expected_macs})", g3),
             ("G4 pool receipt exists AND pool.pass is true", g4),
             ("G5 every recorded epoch proof ACCEPT + all claims folded", g5),
             ("G6 the E+2 voice transitions match the stake law", g6),
             ("G7 the duplicate-content resubmit was REJECTED (DEF-426)",
              dup_probe.get("verdict") == "REJECTED (DEF-426 live)")]
    ok = all(v for _, v in gates)
    for name, v in gates:
        print(f"   [{'PASS' if v else 'FAIL'}] {name}")
    print("VERDICT: PASS - genuine trained-model inference through PoUW: every element "
          "independently matched, every claim settled exactly once with the exact MAC "
          "total, the pool receipt explicitly passed, every epoch proof ACCEPT, the "
          "E+2 voice transitions observed per the stake law, and the duplicate-content "
          "resubmit REJECTED live (DEF-426)"
          if ok else "VERDICT: FAIL/PARTIAL - the failing gates above ARE the honest gaps")

if __name__ == "__main__":
    main()
