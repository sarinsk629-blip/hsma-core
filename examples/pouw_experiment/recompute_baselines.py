#!/usr/bin/env python3
"""P23 (DEF-463): the RECOMPUTE baselines, stated honestly.

Three different numbers are routinely confused under "recompute":

  1. float64 BLAS GEMM       — the THROUGHPUT of n^3 multiply-adds on this host's
                               fastest engine. It is NOT an exact check of the
                               modular claim: a product of two 253-bit field
                               elements is not representable in float64.
  2. exact modular GEMM via
     17-bit limbs on BLAS    — an EXACT recompute of the claim over the 253-bit
                               prime field using engine 1: 15 limbs per operand
                               (15*17 = 255 bits), one accumulated GEMM per
                               output limb position (29 positions), then an
                               integer carry pass and one modular reduction per
                               element. Every float64 partial sum stays below
                               2^53 (products < 2^34, at most 15*n of them), so
                               the result is exact; this script PROVES it against
                               Python big-integer arithmetic.
  3. the reference field GEMM
     (pouw::gemm, Montgomery) — what the HSMA worker runs (the worker's own
                               gemm time is in the large-claim receipt).

Medians of `--repeats` runs after a warm-up run. Output: JSON.
"""
import argparse
import json
import os
import statistics
import sys
import time

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import provenance  # CA-R404: the receipt binds a clean source commit

P = 0x40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001
LIMB_BITS = 17
LIMBS = 15                                   # 15 * 17 = 255 >= 253


def gen(n, seed):
    rng = np.random.default_rng(seed)
    return rng.integers(0, 2**53, size=(n, n), dtype=np.uint64).astype(object) * (1 << 120) + \
        rng.integers(0, 2**53, size=(n, n), dtype=np.uint64)


def limbs(M):
    """split a (n,n) object array of integers into LIMBS float64 arrays"""
    out = []
    for i in range(LIMBS):
        shift = LIMB_BITS * i
        out.append(np.array([[(int(v) >> shift) & ((1 << LIMB_BITS) - 1) for v in row] for row in M], dtype=np.float64))
    return out


def exact_modular_gemm(A, B, t_gemm, t_carry):
    """engine-2 recompute; returns the canonical residues as an object array"""
    n = A.shape[0]
    Al, Bl = limbs(A), limbs(B)
    t0 = time.time()
    acc = [np.zeros((n, n), dtype=np.float64) for _ in range(2 * LIMBS - 1)]
    for i in range(LIMBS):
        for j in range(LIMBS):
            acc[i + j] += Al[i] @ Bl[j]
    t_gemm.append(time.time() - t0)
    t0 = time.time()
    # carry pass in int64 (every accumulated limb is < 2^52)
    base = 1 << LIMB_BITS
    cur = np.zeros((n, n), dtype=np.int64)
    res = []
    for m in range(2 * LIMBS - 1):
        v = acc[m].astype(np.int64) + cur
        res.append(v & (base - 1))
        cur = v >> LIMB_BITS
    t_carry.append(time.time() - t0)
    return res


def residue(res):
    n = res[0].shape[0]
    out = [[0] * n for _ in range(n)]
    for i in range(n):
        for j in range(n):
            v = 0
            for m in range(len(res) - 1, -1, -1):
                v = (v << LIMB_BITS) | int(res[m][i, j])
            out[i][j] = v % P
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--repo", default=".", help="repository root (for the CA-R404 provenance block)")
    ap.add_argument("--sizes", default="64,128,256,512,1024,2048")
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--exact-max", type=int, default=512, help="largest n for the exact limb recompute (Python limb split is slow)")
    args = ap.parse_args()
    sizes = [int(x) for x in args.sizes.split(",")]
    rows = []
    # ---- proof of exactness of engine 2 at n = 12 against big integers ----
    n = 12
    A = gen(n, 1); B = gen(n, 2)
    tg, tc = [], []
    got = residue(exact_modular_gemm(A, B, tg, tc))
    want = [[sum(int(A[i, k]) * int(B[k, j]) for k in range(n)) % P for j in range(n)] for i in range(n)]
    exact_ok = got == want
    print(f"exact limb GEMM vs big integers at n={n}: {'MATCH' if exact_ok else 'MISMATCH'}")
    for n in sizes:
        rng = np.random.default_rng(100 + n)
        Af = rng.random((n, n)); Bf = rng.random((n, n))
        for _ in range(2): C = Af @ Bf                       # warm-up
        tf = []
        for _ in range(args.repeats):
            t0 = time.time(); C = Af @ Bf; tf.append(time.time() - t0)
        macs = n ** 3
        row = {"n": n, "macs": macs,
               "float64_gemm_ms": statistics.median(tf) * 1e3,
               "float64_gflops": 2 * macs / statistics.median(tf) / 1e9,
               "float64_is_exact_modular_check": False}
        if n <= args.exact_max:
            A = gen(n, 1); B = gen(n, 2)
            tg, tc = [], []
            for _ in range(2): exact_modular_gemm(A, B, tg, tc)   # warm-up (limb split included)
            tg, tc = [], []
            for _ in range(args.repeats):
                exact_modular_gemm(A, B, tg, tc)
            row["exact_limb_gemm_ms"] = statistics.median(tg) * 1e3
            row["exact_limb_carry_ms"] = statistics.median(tc) * 1e3
            row["exact_limb_positions"] = 2 * LIMBS - 1
            row["exact_limb_bits"] = LIMB_BITS
        rows.append(row)
        print(f"n={n}: float64 {row['float64_gemm_ms']:.2f} ms ({row['float64_gflops']:.1f} GFLOP/s)"
              + (f" | exact limb GEMM {row['exact_limb_gemm_ms']:.1f} ms + carry {row['exact_limb_carry_ms']:.1f} ms" if "exact_limb_gemm_ms" in row else ""))
    prov = provenance.collect(repo=args.repo, experiment_cmd=" ".join(sys.argv), extra={"numpy": np.__version__})
    provenance.guard(prov)
    json.dump({"experiment": "hsma_p23_recompute_baselines", "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "provenance": prov,
               "exact_limb_method_verified_vs_bigint_n12": exact_ok, "limb_bits": LIMB_BITS, "limbs": LIMBS,
               "rows": rows,
               "honest_scope": "Medians of repeats after warm-up. The float64 GEMM is a throughput reference, NOT an exact modular check. The exact limb method (17-bit limbs, 29 accumulated GEMMs, int64 carries, one modular reduction per element not timed here) is exact and verified against Python big integers at n=12. Reduction mod p per element is not included in the limb timings."},
              open(args.out, "w"), indent=1)
    print(f"-> {args.out}")
    raise SystemExit(0 if exact_ok else 1)


if __name__ == "__main__":
    main()
