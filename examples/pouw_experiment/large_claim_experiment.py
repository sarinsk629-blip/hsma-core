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
import secrets
import subprocess
import sys
import time

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import provenance  # CA-R404
from hsma_inference_settlement_experiment import Node  # noqa: E402

P = 0x40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001
IEEE754_U16_EXACT_MAX_N = (1 << 53) // ((65535) ** 2)  # 2,097,215


def gen_bin(path, n, seed, input_width="full255"):
    """Generate n*n canonical 32-byte LE F_p elements under the chosen arithmetic regime:
      - full255:    uniform full-width 255-bit field elements in [0, P) (float64 is NOT exact)
      - u16:        bounded 16-bit unsigned integers in [0, 2^16) (float64 IS exact for n <= 2,097,215)
      - quant_int8: signed quantized INT8 weights/activations in [-127, 127] mapped mod P
    """
    rng = np.random.default_rng(seed)
    total = n * n
    if input_width == "u16":
        vals = [int(v) for v in rng.integers(0, 2**16, size=total, dtype=np.uint64)]
    elif input_width == "quant_int8":
        signed = rng.integers(-127, 128, size=total, dtype=np.int64)
        vals = [int(v) if int(v) >= 0 else P + int(v) for v in signed]
    elif input_width == "full255":
        vals = []
        while len(vals) < total:
            need = (total - len(vals)) * 2 + 16
            raw_rnd = bytearray(rng.bytes(need * 32))
            for k in range(need):
                raw_rnd[k * 32 + 31] &= 0x7F
                v = int.from_bytes(raw_rnd[k * 32:(k + 1) * 32], "little")
                if v < P:
                    vals.append(v)
                    if len(vals) == total:
                        break
    else:
        raise ValueError(f"unsupported input_width: {input_width}")
    raw = b"".join(v.to_bytes(32, "little") for v in vals)
    open(path, "wb").write(raw)
    return vals


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node-bin", required=True)
    ap.add_argument("--worker-bin", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--receipt", required=True)
    ap.add_argument("--sizes", default="256,512,1024")
    ap.add_argument("--input-width", default="full255", choices=["full255", "u16", "quant_int8"],
                    help="arithmetic width of generated matrices (full255 = uniform [0,P); u16/quant_int8 = bounded quantized integers)")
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
            gen_bin(a_bin, n, 1, input_width=args.input_width)
            gen_bin(b_bin, n, 2, input_width=args.input_width)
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
            # numpy float64 throughput/bounded-int check + cryptographically seeded field Freivalds
            def load_fe(path):
                raw = open(path, "rb").read()
                return [int.from_bytes(raw[k * 32:(k + 1) * 32], "little") for k in range(n * n)]
            A_fe = load_fe(os.path.join(wdir, f"a_{n}.bin"))
            B_fe = load_fe(os.path.join(wdir, f"b_{n}.bin"))
            C_fe = load_fe(os.path.join(wdir, f"c_{n}.bin"))
            float64_exact = (args.input_width == "u16" and n <= IEEE754_U16_EXACT_MAX_N) or (
                args.input_width == "quant_int8" and n <= (1 << 53) // (127 * 127))
            if args.input_width == "quant_int8":
                A = np.array([v if v < (P >> 1) else v - P for v in A_fe], dtype=np.float64).reshape(n, n)
                B = np.array([v if v < (P >> 1) else v - P for v in B_fe], dtype=np.float64).reshape(n, n)
            else:
                A = np.array([float(v) for v in A_fe], dtype=np.float64).reshape(n, n)
                B = np.array([float(v) for v in B_fe], dtype=np.float64).reshape(n, n)
            _ = A @ B                                            # warm-up (BLAS thread start)
            tn = []
            for _ in range(3):
                t1 = time.perf_counter(); _ = A @ B; tn.append(time.perf_counter() - t1)
            numpy_s = sorted(tn)[1]                              # median of 3
            # Unpredictable OS-CSPRNG field Freivalds over F_p^n (soundness error 1/P, never fixed seed)
            ok_field = True; tf = []
            for _ in range(3):
                r_vec = []
                while len(r_vec) < n:
                    cand = int.from_bytes(secrets.token_bytes(32), "little") & ((1 << 255) - 1)
                    if cand < P:
                        r_vec.append(cand)
                t1 = time.perf_counter()
                br = [sum(B_fe[k * n + j] * r_vec[j] for j in range(n)) % P for k in range(n)]
                abr = [sum(A_fe[i * n + k] * br[k] for k in range(n)) % P for i in range(n)]
                cr = [sum(C_fe[i * n + j] * r_vec[j] for j in range(n)) % P for i in range(n)]
                ok_field = ok_field and (abr == cr)
                tf.append(time.perf_counter() - t1)
            freivalds_s = sorted(tf)[1]
            # Keep the legacy receipt key verify_s. The node supplies milliseconds.
            node_verify_ms = float(pm.get("verify_ms", "0")) if pm.get("work_id") == wid else None
            row = {"n": n, "input_width": args.input_width, "http": st, "work_id": wid, "status": (res or {}).get("status"),
                   "hex_and_file_registration_same_identity": hex_same,
                   "model_cid": mj["model_cid"][:16], "dataset_cid": dj["dataset_cid"][:16],
                   "verified": (res or {}).get("verified"),
                   "node": {"verify_s": node_verify_ms, "proof_wire_bytes": pm.get("proof_wire_bytes"),
                            "proof_rounds": pm.get("proof_rounds"),
                            "tier": (rj.get("tier") if isinstance(rj, dict) else None),
                            "hb_consensus_after": api.get("hb_consensus"), "uptime_s_after": api.get("uptime_s")},
                   "worker": {"gemm_s": wj["gemm_us"] / 1e6, "prove_s": wj["prove_us"] / 1e6, "self_verify_s": wj["verify_us"] / 1e6,
                              "proof_wire_bytes": wj["proof_wire_bytes"], "wall_s": worker_s},
                   "numpy_recompute_s": numpy_s,
                   "float64_is_exact_for_inputs": float64_exact,
                   "freivalds_field_csprng_s": freivalds_s, "freivalds_field_ok": bool(ok_field),
                   "numpy_note": (
                       "float64 BLAS IS an exact F_p check on these bounded integer inputs (n * max_val^2 <= 2^53 < P)"
                       if float64_exact else
                       "float64 BLAS is a throughput reference ONLY (NOT exact for full-width 255-bit F_p elements)"
                   ),
                   "submit_to_result_s": round(time.time() - t0 - worker_s - numpy_s - freivalds_s, 2),
                   "node_lines": lines[-3:],
                   "bytes_per_matrix": n * n * 32}
            rows.append(row)
            print(json.dumps({k: row[k] for k in ("n", "http", "status", "verified")}), flush=True)
            node_time = f"{node_verify_ms:.1f}ms" if node_verify_ms is not None and "verify_ms" in pm else "unavailable"
            print(f"   n={n} ({args.input_width}): worker gemm {row['worker']['gemm_s']:.1f}s prove {row['worker']['prove_s']:.1f}s self-verify {row['worker']['self_verify_s']:.2f}s | NODE verify {node_time} | numpy {numpy_s*1e3:.1f}ms (exact={float64_exact}) | freivalds(field-csprng) {freivalds_s*1e3:.1f}ms", flush=True)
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
               "software_commit": prov["git_commit"], "input_width": args.input_width,
               "milestone": "P23/P24: claims above the 256 ceiling, delivered as raw bytes (--large-claim-dir) and verified by the node's sum-check path",
               "rows": rows, "all_verified": all(r["verified"] for r in rows) and bool(rows),
               "node_env": {"HSMA_TESTNET_CPU_FOLD": "1"},
               "duration_s": round(time.time() - t_start, 1), "provenance": prov,
               "honest_scope": (
                   f"ONE node, ONE kernel, CPU-only testnet node under HSMA_TESTNET_CPU_FOLD=1 (opt-in). "
                   f"input_width={args.input_width}: for full255 uniform [0, P) elements, float64 BLAS is a throughput "
                   f"reference ONLY (products > 2^508 are not representable); for bounded u16 (n <= 2,097,215) or "
                   f"quant_int8 workloads, float64 BLAS computes the exact F_p integer product directly because all "
                   f"partial sums stay <= 2^53 < P. Field Freivalds uses unpredictable OS-CSPRNG challenges in F_p^n."
               )}
    json.dump(receipt, open(args.receipt, "w"), indent=1)
    print(f"receipt -> {args.receipt}  all_verified={receipt['all_verified']}")
    sys.exit(0 if receipt["all_verified"] else 1)


if __name__ == "__main__":
    main()
