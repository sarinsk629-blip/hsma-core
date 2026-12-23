#!/usr/bin/env python3
"""
HSMA :: p12_demand_experiment.py - the P1/P2 DEMAND LAW, proven LIVE
(DEF-427; docs/ECONOMIC_USEFULNESS_DESIGN.md §3/§4).

The Dec-2026 audit's arc, closed end to end on one node running
`--demand-policy strict`:

  P10 receipt (open policy):  9 one-element mutations -> FULL credit
                              ("FARMING CONFIRMED" — unique != useful)
  THIS receipt (strict):      the SAME shapes -> ZERO, with the reason named,
                              while the LEGITIMATE pattern still pays full.

The run:

  [1] trains the SAME dense net on the SAME scikit-learn digits split as the
      30-claim experiment (the training law is IMPORTED from
      hsma_inference_settlement_experiment.py — one law, not a copy);
  [2] registers the model  (P1: model_cid = SHA256("HSMA/POUW/MODEL/v1"||
      le32(n)||a_bytes), cross-checked against the pure-Python mirror);
  [3] registers a dataset of 10 REAL test-image batches (P2:
      dataset_cid = SHA256("HSMA/POUW/DATASET/v1"||le32(n)||le64(count)||
      concat(batch_cid)));
  [4] submits the FARMING SHAPES first (they become the epoch's first folds —
      the zero-credit events are observable at the FIRST fold, not hidden in a
      later one):
        F1 a one-element mutation WITH forged provenance  -> 400 (no work id)
        F2 a one-element mutation, model-bound, NO provenance -> settles 0
        F3 a random unbound GEMM                          -> settles 0
  [5] submits 10 LEGITIMATE claims (same trained weights x 10 DISTINCT
      real-image batches, each with model_cid + dataset_cid + batch_index)
      -> full credit each (the legitimate repeated-inference pattern is
      UNTOUCHED — that is the design's promise);
  [6] the identity probes: claim 1's exact bytes again -> 409; AND the
      RE-PROVENANCING attack — the same bytes claimed through a SECOND
      dataset (same batches, rotated indices) -> 409, because the dataset
      is the EVIDENCE, not the identity (cid_v2 excludes it by design).

Verdict gates (FAIL-CLOSED — the printed PASS requires ALL):
  G1 every legitimate provenanced claim settled FULL credit
  G2 every farming shape settled 0 with the reason named in the node log
  G3 the forged-provenance submission was a hard 400 (no work id consumed)
  G4 both duplicate probes were 409 with the v2 identity named
  G5 the pool receipt exists AND passes; the /verifier demand counters
     match the law (settled_provenanced == claims, zero_unbound == 1,
     zero_unprovenanced == 1)

Honest scope: ONE solo node; the policy is a LOUD flag (the boot log, the
/api state and the /verifier receipt all carry it); the commitment semantics
("what a registered model / dataset prove and do NOT prove") live in the
design doc — this receipt proves the LAW, not the economics.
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
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
# ONE training law, imported — not a copy (the P1 claim "the GEMM is the
# model's layer" is only as honest as the law that built the layer)
from hsma_inference_settlement_experiment import build_model, mat_to_hex

P = 0x40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001


def le32(v):
    return v.to_bytes(4, "little")


def le64(v):
    return v.to_bytes(8, "little")


def model_cid_py(n, a_raw):
    return hashlib.sha256(b"HSMA/POUW/MODEL/v1" + le32(n) + a_raw).hexdigest()


def batch_cid_py(b_raw):
    return hashlib.sha256(b"HSMA/POUW/BATCH/v1" + b_raw).hexdigest()


def dataset_cid_py(n, batch_cids):
    cat = b"HSMA/POUW/DATASET/v1" + le32(n) + le64(len(batch_cids)) + b"".join(bytes.fromhex(c) for c in batch_cids)
    return hashlib.sha256(cat).hexdigest()


def cid_v2_py(n, ic_hex, mcid_hex):
    return hashlib.sha256(b"HSMA/POUW/WORK-CONTENT/v2" + le32(n)
                          + bytes.fromhex(ic_hex) + bytes.fromhex(mcid_hex)).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", default="http://localhost:32233")
    ap.add_argument("--node-log", default="node.log")
    ap.add_argument("--claims", type=int, default=10,
                    help="legitimate provenanced claims (10 = one full epoch fold)")
    ap.add_argument("--receipt", default="receipt_p12_demand_policy.json")
    ap.add_argument("--repo", default=".")
    args = ap.parse_args()
    n = 65
    BATCH_STRIDE = 7

    print("== [1/6] training the REAL model (the 30-claim experiment's law, imported) ==")
    t_start = time.time()
    W1q, maxabs, acc_float, acc_quant, Xte65, yte = build_model()
    a_hex = mat_to_hex(W1q)
    a_raw = bytes.fromhex(a_hex)
    print(f"   trained 65x65 dense layer: float test-acc {acc_float:.4f} "
          f"quantized-forward {acc_quant:.4f} (LOCAL CONTEXT ONLY)")
    assert len(Xte65) - n >= (args.claims + 2) * BATCH_STRIDE, "not enough test windows"

    print("== [2/6] node handshake + P1 model registration ==")
    class Node:
        def __init__(self, base):
            self.base = base.rstrip("/")
            self.key = None
        def get(self, path, timeout=30):
            req = urllib.request.Request(self.base + path)
            if self.key: req.add_header("Authorization", "Bearer " + self.key)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode())
        def post_raw(self, path, body, timeout=120):
            req = urllib.request.Request(self.base + path, data=body.encode(), method="POST")
            req.add_header("Authorization", "Bearer " + self.key)
            req.add_header("Content-Type", "application/json")
            try:
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    return r.status, r.read().decode()
            except urllib.error.HTTPError as e:
                return e.code, e.read().decode()
        def api_key(self):
            self.key = self.get("/api_key")["api_key"]

    node = Node(args.node)
    node.api_key()

    def submit_retry(body_json, what="", max_wait=180):
        """The honest client behavior on 429: wait and retry. The rate limit is
        10/min per key — a long run SPANS windows, so a 429 is expected, not an
        error. Returns (status, body)."""
        t0 = time.time()
        while True:
            st_http, rbody = node.post_raw("/submit_gemm", body_json)
            if st_http != 429:
                return st_http, rbody
            if time.time() - t0 > max_wait:
                return st_http, rbody
            print(f"      rate-limited (429) on {what} — waiting 30s and retrying")
            time.sleep(30)

    st = node.get("/api")
    print(f"   node epoch {st['epoch']} | demand_policy: {st.get('demand_policy')}")
    if st.get("demand_policy") != "strict":
        raise SystemExit("FATAL: the node is NOT in strict mode — start it with "
                         "--demand-policy strict (this receipt is meaningless otherwise)")
    mirror_mcid = model_cid_py(n, a_raw)
    st_http, body = node.post_raw("/register_model",
                                  json.dumps({"n": n, "weights": a_hex}))
    reg = json.loads(body)
    mcid = reg.get("model_cid", "")
    model_mirror_ok = (st_http == 200 and mcid == mirror_mcid)
    print(f"   model_cid {mcid[:24]}... | node==mirror: {model_mirror_ok} "
          f"(sha256('HSMA/POUW/MODEL/v1'||le32(65)||a_bytes))")
    if not model_mirror_ok:
        raise SystemExit("FATAL: the node's model_cid does not match the Python mirror")

    print("== [3/6] P2 dataset registration (10 REAL test-image batches) ==")
    batches = []
    for c in range(args.claims):
        s = c * BATCH_STRIDE
        Xb_c = Xte65[s:s + n]
        b_hex_c = mat_to_hex(Xb_c.T)
        batches.append({"idx": c, "b_hex": b_hex_c,
                        "bcid": batch_cid_py(bytes.fromhex(b_hex_c)),
                        "ic": hashlib.sha256(a_raw + bytes.fromhex(b_hex_c)).hexdigest()})
    st_http, body = node.post_raw("/register_dataset",
                                  json.dumps({"n": n, "batches": [b["b_hex"] for b in batches]}))
    reg = json.loads(body)
    dcid = reg.get("dataset_cid", "")
    ds_mirror = dataset_cid_py(n, [b["bcid"] for b in batches])
    ds_mirror_ok = (st_http == 200 and dcid == ds_mirror)
    print(f"   dataset_cid {dcid[:24]}... | node==mirror: {ds_mirror_ok} | "
          f"batches: {reg.get('batches')}")
    if not ds_mirror_ok:
        raise SystemExit("FATAL: the node's dataset_cid does not match the Python mirror")

    print("== [4/6] the FARMING SHAPES (they fold FIRST — no hiding in a later epoch) ==")
    farming = []
    # F1: a one-element mutation WITH forged provenance (claims the committed
    # index 0 but the bytes are mutated) -> hard 400, no work id consumed
    mut_raw = bytearray(bytes.fromhex(batches[0]["b_hex"]))
    mut_raw[65 * 32 + 5] ^= 1     # one byte of one field element
    st_http, body = node.post_raw("/submit_gemm", json.dumps(
        {"n": n, "a": a_hex, "b": mut_raw.hex(),
         "model_cid": mcid, "dataset_cid": dcid, "batch_index": 0}))
    f1 = {"shape": "one-element mutation WITH forged provenance",
          "http_status": st_http,
          "verdict": "REJECTED 400, no work id consumed" if st_http == 400
                     else f"NOT REJECTED ({st_http}) — FAIL"}
    farming.append(f1)
    print(f"   F1 {f1['verdict']}")
    time.sleep(6.5)
    # F2: the same mutation WITHOUT provenance fields (model-bound only)
    st_http, body = submit_retry(json.dumps(
        {"n": n, "a": a_hex, "b": mut_raw.hex(), "model_cid": mcid}), "F2")
    f2 = {"shape": "one-element mutation, model-bound, NO provenance",
          "http_status": st_http, "work_id": json.loads(body).get("work_id"),
          "expect_settle": 0}
    farming.append(f2)
    print(f"   F2 queued as work {f2['work_id']} (expect settle 0: USEFULNESS_UNPROVENANCED)")
    time.sleep(6.5)
    # F3: a random unbound GEMM (arbitrary computation, no model at all)
    st = (1337 * 2 + 1) & 0xFFFFFFFFFFFFFFFF
    def rnd():
        nonlocal st
        st ^= (st << 13) & 0xFFFFFFFFFFFFFFFF
        st ^= st >> 7
        st ^= (st << 17) & 0xFFFFFFFFFFFFFFFF
        return (st * 0x9E3779B97F4A7C15) % (1 << 64)
    rnd_a = "".join(((rnd() % (1 << 254)).to_bytes(32, "little")).hex() for _ in range(n * n))
    rnd_b = "".join(((rnd() % (1 << 254)).to_bytes(32, "little")).hex() for _ in range(n * n))
    st_http, body = submit_retry(json.dumps({"n": n, "a": rnd_a, "b": rnd_b}), "F3")
    f3 = {"shape": "random unbound GEMM (no registered model)",
          "http_status": st_http, "work_id": json.loads(body).get("work_id"),
          "expect_settle": 0}
    farming.append(f3)
    print(f"   F3 queued as work {f3['work_id']} (expect settle 0: USEFULNESS_UNBOUND)")

    print("== [5/6] the 10 LEGITIMATE claims (same weights x 10 DISTINCT real batches) ==")
    legit = []
    for b in batches:
        body = json.dumps({"n": n, "a": a_hex, "b": b["b_hex"],
                           "model_cid": mcid, "dataset_cid": dcid,
                           "batch_index": b["idx"]})
        st_http, rbody = submit_retry(body, f"claim batch {b['idx']}")
        rj = json.loads(rbody)
        rec = {"batch_index": b["idx"], "http_status": st_http,
               "work_id": rj.get("work_id"),
               "demand_class": rj.get("demand_class"),
               "eligible": rj.get("useful_work_eligible"),
               "ic": b["ic"], "cid_v2": cid_v2_py(n, b["ic"], mcid)}
        legit.append(rec)
        print(f"   claim batch {b['idx']:2d} -> work {rec['work_id']} "
              f"class={rec['demand_class']} eligible={rec['eligible']} "
              f"({st_http})")
        time.sleep(7.2)

    print("== [5b/6] the identity probes: duplicate + RE-PROVENANCING attack ==")
    # P-a: claim 1's exact bytes + same paperwork -> 409 (in-flight or v2)
    st_http, body = submit_retry(json.dumps(
        {"n": n, "a": a_hex, "b": batches[0]["b_hex"],
         "model_cid": mcid, "dataset_cid": dcid, "batch_index": 0}), "dup probe")
    pj = json.loads(body)
    probe_dup = {"http_status": st_http, "error": pj.get("error"),
                 "content_identity_v2": pj.get("content_identity_v2"),
                 "v2_matches_mirror": pj.get("content_identity_v2") == legit[0]["cid_v2"]}
    print(f"   duplicate of claim 1 -> HTTP {st_http} "
          f"(v2 mirror match: {probe_dup['v2_matches_mirror']})")
    time.sleep(6.5)
    # P-b: RE-PROVENANCING — register a SECOND dataset with the same batches
    # at ROTATED indices, then claim claim-1's bytes through it. The dataset
    # is the evidence, not the identity: cid_v2 excludes it, so this must be
    # a 409 too (the attack the dataset-bearing identity would have allowed).
    rotated = [b["b_hex"] for b in batches[1:]] + [batches[0]["b_hex"]]
    st_http, body = node.post_raw("/register_dataset", json.dumps({"n": n, "batches": rotated}))
    dcid2 = json.loads(body).get("dataset_cid", "")
    st_http, body = submit_retry(json.dumps(
        {"n": n, "a": a_hex, "b": batches[0]["b_hex"],
         "model_cid": mcid, "dataset_cid": dcid2, "batch_index": args.claims - 1}),
        "re-provenance probe")
    pj = json.loads(body)
    probe_reprov = {"second_dataset_cid": dcid2, "http_status": st_http,
                    "error": pj.get("error"),
                    "content_identity_v2": pj.get("content_identity_v2"),
                    "v2_matches_mirror": pj.get("content_identity_v2") == legit[0]["cid_v2"]}
    print(f"   re-provenanced through dataset 2 -> HTTP {st_http} "
          f"(v2 mirror match: {probe_reprov['v2_matches_mirror']} — the dataset is NOT the identity)")

    print("== [6/6] chasing the folds + writing the receipt ==")
    # wait for BOTH folds (farming shapes fold first, then the legit claims)
    pool_receipt = None
    for _ in range(240):
        time.sleep(1.0)
        try:
            v = node.get("/verifier")
            d = v.get("demand", {})
            if (d.get("settled_provenanced") or 0) >= args.claims:
                pool_receipt = v
                break
        except Exception:
            pass

    # parse the node log (settlement lines + the 0-credit reasons)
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
                    # the 0-credit lines name the reason — "work_id N: REASON — settled 0"
                    zeros.append({"work_id": int(re.search(r"work_id (\d+)", line).group(1)),
                                  "reason": line.split(": ", 1)[1].split(" — ")[0].strip()})
    except FileNotFoundError:
        print(f"   WARN: node log {args.node_log} not found (honest zeros)")

    full = n ** 3
    legit_full = sum(1 for r in legit if settles.get(int(r["work_id"])) == full)
    f2_zero = any(z["work_id"] == int(farming[1]["work_id"]) for z in zeros)
    f3_zero = any(z["work_id"] == int(farming[2]["work_id"]) for z in zeros)
    dem = (pool_receipt or {}).get("demand", {})
    pr = (pool_receipt or {}).get("pool", {})

    try:
        commit = subprocess.run(["git", "rev-parse", "--short=12", "HEAD"],
                                cwd=args.repo, capture_output=True, text=True,
                                timeout=10).stdout.strip()
    except Exception:
        commit = "unknown"

    g1 = legit_full == args.claims
    g2 = f2_zero and f3_zero and len(zeros) >= 2
    g3 = farming[0]["http_status"] == 400
    g4 = (probe_dup["http_status"] == 409 and probe_dup["v2_matches_mirror"]
          and probe_reprov["http_status"] == 409 and probe_reprov["v2_matches_mirror"])
    g5 = ((pr.get("pass") is True) and (dem.get("settled_provenanced") == args.claims)
          and (dem.get("zero_unbound") == 1) and (dem.get("zero_unprovenanced") == 1))
    gates = [("G1 every legitimate provenanced claim settled FULL credit", g1),
             ("G2 every farming shape settled 0 with the reason NAMED in the log", g2),
             ("G3 forged provenance was a hard 400 (no work id consumed)", g3),
             ("G4 duplicate + re-provenancing were 409 with the v2 identity matching the mirror", g4),
             ("G5 the pool receipt passes and the /verifier demand counters match the law", g5)]
    ok = all(v for _, v in gates)
    receipt = {
        "experiment": "hsma_p12_demand_policy_v1",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "node": args.node, "software_commit": commit,
        "policy": "strict (--demand-policy strict; P1 registered models + P2 dataset provenance, DEF-427)",
        "model": {"training_law": "IMPORTED from hsma_inference_settlement_experiment.py "
                                  "(the 30-claim experiment's exact law — one law, not a copy)",
                  "float_test_acc_full": acc_float, "quantized_forward_test_acc": acc_quant,
                  "context_only": "LOCAL model context; the PoUW verification is exact field arithmetic",
                  "model_cid": mcid, "model_cid_mirror_match": model_mirror_ok},
        "dataset": {"dataset_cid": dcid, "dataset_cid_mirror_match": ds_mirror_ok,
                    "batches": args.claims, "batch_stride": BATCH_STRIDE,
                    "content": "DISTINCT batches of REAL scikit-learn digits test images"},
        "farming_shapes": farming,
        "zero_credit_events_from_log": zeros,
        "legitimate_claims": [{"batch_index": r["batch_index"], "work_id": r["work_id"],
                               "demand_class": r["demand_class"], "eligible": r["eligible"],
                               "macs_settled": settles.get(int(r["work_id"]), 0)} for r in legit],
        "identity_probes": {"duplicate": probe_dup, "re_provenancing": probe_reprov},
        "pool_receipt": {"pool": pr, "demand": dem},
        "gates": [{"gate": g[0], "pass": g[1]} for g in gates],
        "verdict": ("FARMING CLOSED: on the strict demand policy the audit's farming shapes "
                    "(one-element mutations, random GEMM, re-provenanced duplicates) settle ZERO "
                    "with the reason named, while the legitimate pattern (same trained model x "
                    "committed real-data batches) still earns full credit — the P10 receipt's "
                    "'FARMING CONFIRMED' is answered by design, implemented, and measured."
                    if ok else "VERDICT: FAIL/PARTIAL — the failing gates above ARE the honest gaps"),
        "honest_scope": {
            "what_this_proves": "the P1/P2 law works on a live node: model binding, dataset "
                                "provenance, the strict settlement classification, and the "
                                "identity (dataset excluded) all hold end to end",
            "what_this_does_NOT_prove": "the registered model is REAL/demanded (registration is "
                                        "Sybil-open — the P1.5 identity/bond step), that the "
                                        "dataset is valuable demand (P3), cross-node dedup (T3, "
                                        "the 5.1-5.4 fleet path), or two-machine operation",
            "scope": "ONE solo node; the policy is a LOUD boot flag recorded in every receipt",
            "api_key": "REDACTED (policy: never stored or logged)",
        },
        "timing": {"total_s": round(time.time() - t_start, 1)},
    }
    out = json.dumps(receipt, indent=1)
    if re.search(r"hsma_[0-9a-f]{20,}", out):
        raise SystemExit("FATAL: receipt contains an API-key pattern - refusing to write")
    with open(args.receipt, "w") as f:
        f.write(out)
    print(f"   receipt -> {args.receipt} ({len(out)} bytes, key-pattern scanned)")
    print("== verdict ==")
    for name, v in gates:
        print(f"   [{'PASS' if v else 'FAIL'}] {name}")
    print(f"   {receipt['verdict']}")


if __name__ == "__main__":
    main()
