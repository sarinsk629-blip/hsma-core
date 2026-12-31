#!/usr/bin/env python3
"""P23 (DEF-465): the LARGE-CLAIM experiment — the first proof above the 256 ceiling.

For each n in the list: generate binary matrices, register the model and the
dataset on an external-proof node booted with --claim-n-max and
--large-claim-dir, run the worker in --raw mode (it writes c.bin/proof.bin
into the claim dir), submit the claim by FILE NAME, wait for the node to
settle, and read the node's own proof metrics. Then time numpy's recompute
and the Freivalds check on the same matrices.

The verifier's cost is the node's `crypto verification` number (what the node
spent on the sum-check + commitments), NOT the worker's self-check.
"""
import argparse
import json
import os
import subprocess
import sys
import time

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import provenance  # CA-R404
from hsma_inference_settlement_experiment import Node  # noqa: E402

P = 0x40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001


def gen_bin(path, n, seed):
    rng = np.random.default_rng(seed)
    vals = rng.integers(0, 2**16, size=n * n, dtype=np.uint64)
    raw = b"".join(int(v).to_bytes(32, "little") for v in vals)
    open(path, "wb").write(raw)
    return vals


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node-bin", required=True)
    ap.add_argument("--worker-bin", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--receipt", required=True)
    ap.add_argument("--sizes", default="256,512,1024")
    ap.add_argument("--port", type=int, default=34233)
    ap.add_argument("--build-type", default="Release")
    args = ap.parse_args()
    sizes = [int(x) for x in args.sizes.split(",")]
    scratch = "/tmp/p23/large_claim"
    claim_dir = os.path.join(scratch, "claims")
    os.makedirs(claim_dir, exist_ok=True)
    port = args.port
    xport = port + 1000
    args.node_bin, args.worker_bin = os.path.abspath(args.node_bin), os.path.abspath(args.worker_bin)
    node_cmd = [args.node_bin, str(port), "--demand-policy", "strict", "--shape-law", "exact",
                "--verify-mode", "external-proof", "--challenge-law", "sha2",
                "--claim-n-max", "4096", "--large-claim-dir", claim_dir]
    log = open(os.path.join(scratch, "node.log"), "ab")
    # the 6.16/6.17 rung law: n > 64 on a CPU node is an EXPLICIT operator opt-in (testnet receipt only)
    node_env = {**os.environ, "HSMA_TESTNET_CPU_FOLD": "1"}
    proc = subprocess.Popen(node_cmd, cwd=scratch, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=node_env)
    rows = []
    t_start = time.time()
    try:
        # wait for the explorer AND for the boot-time DKG rotation to settle (the first
        # seconds after "listening" can reset a connection while the ceremony resets)
        import urllib.request
        for _ in range(90):
            try:
                urllib.request.urlopen(f"http://localhost:{xport}/api", timeout=2).read()
                time.sleep(3)
                urllib.request.urlopen(f"http://localhost:{xport}/api", timeout=2).read()
                break
            except Exception:
                time.sleep(1)
        node = Node(f"http://localhost:{xport}")
        for _ in range(10):
            try:
                node.api_key(); break
            except Exception:
                time.sleep(2)
        for n in sizes:
            t0 = time.time()
            a_bin = os.path.join(claim_dir, f"a_{n}.bin")
            b_bin = os.path.join(claim_dir, f"b_{n}.bin")
            gen_bin(a_bin, n, 1)
            gen_bin(b_bin, n, 2)
            # registration by FILE (DEF-465): the model is the weights a, the dataset is the batch b.
            # JSON hex registration caps at n < 512 on a 16 MiB ingest; the 10,000 target is 3.2 GB per matrix.
            mj = node.post("/register_model", json.dumps({"n": n, "weights_file": f"a_{n}.bin"}), timeout=600)
            dj = node.post("/register_dataset", json.dumps({"n": n, "batch_files": [f"b_{n}.bin"]}), timeout=600)
            assert mj.get("model_cid") and dj.get("dataset_cid"), (mj, dj)
            hex_same = None
            if n <= 256:   # cross-check: the hex delivery and the file delivery are the SAME identity
                a_hex = open(a_bin, "rb").read().hex(); b_hex = open(b_bin, "rb").read().hex()
                mh = node.post("/register_model", json.dumps({"n": n, "weights": a_hex}), timeout=600)
                dh = node.post("/register_dataset", json.dumps({"n": n, "batches": [b_hex]}), timeout=600)
                hex_same = (mh.get("model_cid") == mj["model_cid"] and dh.get("dataset_cid") == dj["dataset_cid"])
            # the worker (raw mode): writes c.bin / proof.bin
            # the files live DIRECTLY in the claim dir (plain names: the node refuses a path separator)
            wdir = claim_dir
            os.replace(a_bin, os.path.join(wdir, f"a_{n}.bin")); os.replace(b_bin, os.path.join(wdir, f"b_{n}.bin"))
            tw0 = time.time()
            wr = subprocess.run([args.worker_bin, str(n), os.path.join(wdir, f"a_{n}.bin"), os.path.join(wdir, f"b_{n}.bin"), wdir, "--raw", "--challenge-law", "sha2"],
                                capture_output=True, text=True)
            worker_s = time.time() - tw0
            if wr.returncode != 0:
                raise RuntimeError(f"worker failed at n={n}: {wr.stderr[:300]}")
            wj = json.loads(wr.stdout.strip().splitlines()[-1])
            os.replace(os.path.join(wdir, "c.bin"), os.path.join(wdir, f"c_{n}.bin"))
            os.replace(os.path.join(wdir, "proof.bin"), os.path.join(wdir, f"proof_{n}.bin"))
            # submit by FILE NAME
            body = {"n": n, "a_file": f"a_{n}.bin", "b_file": f"b_{n}.bin",
                    "c_file": f"c_{n}.bin", "proof_file": f"proof_{n}.bin",
                    "model_cid": mj["model_cid"], "dataset_cid": dj["dataset_cid"], "batch_index": 0}
            st, rtxt = node.post_raw("/submit_gemm", json.dumps(body), timeout=600)
            if st != 200:
                raise RuntimeError(f"submit refused at n={n}: HTTP {st} {rtxt[:400]}")
            rj = json.loads(rtxt)
            wid = rj.get("work_id")
            res = None
            for _ in range(3600):
                rr = node.get(f"/result/{wid}")
                if isinstance(rr, dict) and rr.get("status") in ("DONE", "FAILED"):
                    res = rr; break
                time.sleep(1)
            # the node's OWN numbers: /verifier proof_metrics (verify_ms is the node's sum-check
            # verification of the DELIVERED proof — gemm/prove are 0 by design in external-proof mode)
            time.sleep(1)
            ver = node.get("/verifier")
            pm = ver.get("proof_metrics", {}) if isinstance(ver, dict) else {}
            api = node.get("/api") if isinstance(node.get("/api"), dict) else {}
            lines = [ln for ln in open(os.path.join(scratch, "node.log"), errors="replace").read().splitlines()
                     if f"work_id {wid}" in ln and ("proof_metrics" in ln or "settled" in ln or "verify" in ln.lower() or "[proof]" in ln)]
            # numpy + freivalds on the same matrices (float64 — a size reference, not an exact modular check)
            # read each file ONCE (the first version re-read the whole file per element)
            def load_float(path):
                raw = open(path, "rb").read()
                return np.array([int.from_bytes(raw[k * 32:(k + 1) * 32], "little") for k in range(n * n)], dtype=np.float64).reshape(n, n)
            A = load_float(os.path.join(wdir, f"a_{n}.bin"))
            B = load_float(os.path.join(wdir, f"b_{n}.bin"))
            _ = A @ B                                            # warm-up (BLAS thread start)
            C = None; tn = []
            for _ in range(3):
                t1 = time.time(); C = A @ B; tn.append(time.time() - t1)
            numpy_s = sorted(tn)[1]                            # the median of 3
            rng = np.random.default_rng(7)
            ok3 = True; tf = []
            for _ in range(3):
                r = rng.integers(0, 2, size=n).astype(np.float64)
                t1 = time.time(); ok3 = ok3 and np.array_equal(C @ r, A @ (B @ r)); tf.append(time.time() - t1)
            freivalds_s = sorted(tf)[1]
            node_verify_s = float(pm.get("verify_ms", "0")) if pm.get("work_id") == wid else None
            row = {"n": n, "http": st, "work_id": wid, "status": (res or {}).get("status"),
                   "hex_and_file_registration_same_identity": hex_same,
                   "model_cid": mj["model_cid"][:16], "dataset_cid": dj["dataset_cid"][:16],
                   "verified": (res or {}).get("verified"),
                   "node": {"verify_s": node_verify_s, "proof_wire_bytes": pm.get("proof_wire_bytes"),
                            "proof_rounds": pm.get("proof_rounds"),
                            "tier": (rj.get("tier") if isinstance(rj, dict) else None),
                            "hb_consensus_after": api.get("hb_consensus"), "uptime_s_after": api.get("uptime_s")},
                   "worker": {"gemm_s": wj["gemm_us"] / 1e6, "prove_s": wj["prove_us"] / 1e6, "self_verify_s": wj["verify_us"] / 1e6,
                              "proof_wire_bytes": wj["proof_wire_bytes"], "wall_s": worker_s},
                   "numpy_recompute_s": numpy_s, "freivalds_float_s": freivalds_s, "freivalds_float_ok": bool(ok3),
                   "numpy_note": "median of 3 after warm-up; a THROUGHPUT reference only (not an exact modular check); freivalds_float is a float64 size reference on 16-bit values (not an exact modular check either)",
                   "submit_to_result_s": round(time.time() - t0 - worker_s - numpy_s - freivalds_s, 2),
                   "node_lines": lines[-3:],
                   "bytes_per_matrix": n * n * 32}
            rows.append(row)
            print(json.dumps({k: row[k] for k in ("n", "http", "status", "verified")}), flush=True)
            print(f"   n={n}: worker gemm {row['worker']['gemm_s']:.1f}s prove {row['worker']['prove_s']:.1f}s self-verify {row['worker']['self_verify_s']:.2f}s | NODE verify {node_verify_s * 1e3:.1f}ms | numpy {numpy_s*1e3:.1f}ms | freivalds(float) {freivalds_s*1e3:.1f}ms", flush=True)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
        log.close()
    prov = provenance.collect(repo=args.repo, node_bin=args.node_bin, build_type=args.build_type,
                              node_cmd=" ".join(node_cmd), experiment_cmd=" ".join(sys.argv))
    provenance.guard(prov)
    receipt = {"experiment": "hsma_p23_large_claim", "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "software_commit": prov["git_commit"], "milestone": "P23: the first claims above the 256 ceiling, delivered as raw bytes (--large-claim-dir) and verified by the node's sum-check path",
               "rows": rows, "all_verified": all(r["verified"] for r in rows) and bool(rows),
               "node_env": {"HSMA_TESTNET_CPU_FOLD": "1"},
               "duration_s": round(time.time() - t_start, 1), "provenance": prov,
               "honest_scope": "ONE node, ONE kernel, a CPU-only testnet node under HSMA_TESTNET_CPU_FOLD=1 (the 6.16/6.17 rung law, opt-in). numpy is float64 BLAS: a THROUGHPUT reference for n^3 multiply-adds, NOT an exact modular check (the sum-check proves a product over the 253-bit prime field; float64 products of full-width elements are not exact and not even representable). The node's verify time is its own /verifier proof_metrics.verify_ms (the sum-check verification of the delivered proof — gemm/prove are 0 by design in external-proof mode). The model and the dataset were registered by FILE (DEF-465)."}
    json.dump(receipt, open(args.receipt, "w"), indent=1)
    print(f"receipt -> {args.receipt}  all_verified={receipt['all_verified']}")
    sys.exit(0 if receipt["all_verified"] else 1)


if __name__ == "__main__":
    main()
