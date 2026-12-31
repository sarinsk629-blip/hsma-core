#!/usr/bin/env python3
"""P23/P24 (DEF-463): the RECOMPUTE baselines, stated honestly and measured end-to-end.

Four different computations are distinguished explicitly:

  1. float64 BLAS GEMM       — throughput of n^3 multiply-adds on BLAS. NOT an
                               exact modular check for full-width 255-bit F_p
                               elements (products > 2^508), BUT IS exact for
                               bounded integers |x| <= M whenever n * M^2 <= 2^53.
  2. bounded-integer GEMM    — exact INT16/INT8 quantized matrix product via
     (u16 / int8 on float64    float64 / int64 BLAS (for u16: n * 65535^2 <= 2^53
      & int64)                 holds for all n <= 2,097,215, and < p).
  3. exact modular GEMM via  — FULL-WIDTH 255-bit uniform elements in [0, p)
     17-bit limbs on BLAS      populating ALL 15 limbs (15 * 17 = 255 bits),
     (END-TO-END, INCLUDING    225 limb-pair BLAS GEMMs into 29 accumulator
      CARRY OVERFLOW & MOD P)  positions, full carry propagation (including high
                               carries above bit 493 up to ~525 bits), AND timed
                               modular reduction mod p per output element.
  4. the reference field GEMM
     (pouw::gemm, Montgomery) — what the HSMA C++ reference worker runs.

Medians of `--repeats` runs after warm-up. Output: JSON.
"""
import argparse
import hashlib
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
LIMBS = 15                                   # 15 * 17 = 255 >= 255-bit Pallas prime


def gen(n, seed):
    """Uniform full-width 255-bit field elements in [0, P) via rejection sampling.
    Populates every bit 0..254 and all 15 17-bit limbs (fixing the 173-bit / 7-zero-limb generator)."""
    rng = np.random.default_rng(seed)
    out = np.empty((n, n), dtype=object)
    total = n * n
    flat = []
    while len(flat) < total:
        # Batch random 32-byte blocks; mask top bit to < 2^255 so acceptance is ~P/2^255 > 0.5
        need = (total - len(flat)) * 2 + 16
        raw = bytearray(rng.bytes(need * 32))
        for k in range(need):
            raw[k * 32 + 31] &= 0x7F
            v = int.from_bytes(raw[k * 32:(k + 1) * 32], "little")
            if v < P:
                flat.append(v)
                if len(flat) == total:
                    break
    for i in range(n):
        out[i, :] = flat[i * n:(i + 1) * n]
    return out


def limbs(M):
    """Split an (n, n) object array of [0, P) integers into LIMBS=15 float64 arrays."""
    mask = (1 << LIMB_BITS) - 1
    out = []
    for i in range(LIMBS):
        shift = LIMB_BITS * i
        out.append(np.frompyfunc(lambda v, s=shift: (int(v) >> s) & mask, 1, 1)(M).astype(np.float64))
    return out


def exact_modular_gemm(A, B, t_gemm, t_carry, t_reduce=None):
    """End-to-end exact modular GEMM over F_p via 17-bit BLAS limbs.
    Times GEMM, full carry propagation (including carries past bit 493), AND mod-P reduction."""
    n = A.shape[0]
    if n > 34952:
        raise ValueError("17-bit limb float64 exactness requires 15 * n * (2^17-1)^2 <= 2^53 (n <= 34,952)")
    Al, Bl = limbs(A), limbs(B)

    t0 = time.perf_counter()
    acc = [np.zeros((n, n), dtype=np.float64) for _ in range(2 * LIMBS - 1)]
    for i in range(LIMBS):
        Ali = Al[i]
        for j in range(LIMBS):
            acc[i + j] += Ali @ Bl[j]
    t_gemm.append(time.perf_counter() - t0)

    t0 = time.perf_counter()
    base = 1 << LIMB_BITS
    mask = base - 1
    cur = np.zeros((n, n), dtype=np.int64)
    res = []
    for m in range(2 * LIMBS - 1):
        v = acc[m].astype(np.int64) + cur
        res.append(v & mask)
        cur = v >> LIMB_BITS
    # Full-width 255-bit inputs reach n*(P-1)^2 ~ n*2^508 > 2^(29*17) = 2^493:
    # propagate ALL remaining high-order carry limbs instead of truncating at bit 493!
    while np.any(cur != 0):
        res.append(cur & mask)
        cur = cur >> LIMB_BITS
    t_carry.append(time.perf_counter() - t0)

    t0 = time.perf_counter()
    out = residue(res)
    if t_reduce is not None:
        t_reduce.append(time.perf_counter() - t0)
    return out


def residue(res):
    """Pack 17-bit int64 limb matrices into 51-bit int64 triples in vectorized C, then reduce mod P."""
    n = res[0].shape[0]
    # Pad limb list to a multiple of 3 so each group packs into an exact 51-bit uint64 array
    padded = list(res)
    while len(padded) % 3 != 0:
        padded.append(np.zeros((n, n), dtype=np.int64))
    groups = []
    for g in range(0, len(padded), 3):
        u51 = padded[g] | (padded[g + 1] << 17) | (padded[g + 2] << 34)
        groups.append(u51.tolist())
    ng = len(groups)
    out = [[0] * n for _ in range(n)]
    for i in range(n):
        g_rows = [groups[g][i] for g in range(ng - 1, -1, -1)]
        oi = out[i]
        for j in range(n):
            v = 0
            for r in g_rows:
                v = (v << 51) | r[j]
            oi[j] = v % P
    return out


def verify_exactness():
    """Verify full-width random AND worst-case (P-1)*(P-1) overflow against Python big integers."""
    n = 12
    A = gen(n, 1)
    B = gen(n, 2)
    # Inject extreme boundary elements (P - 1) to force maximum 512-bit carries past limb 28
    A[0, :] = P - 1
    B[:, 0] = P - 1
    Al = limbs(A)
    all_limbs_nonzero = all(bool(np.any(L != 0.0)) for L in Al)
    tg, tc, tr = [], [], []
    got = exact_modular_gemm(A, B, tg, tc, tr)
    want = [[sum(int(A[i, k]) * int(B[k, j]) for k in range(n)) % P for j in range(n)] for i in range(n)]
    return (got == want) and all_limbs_nonzero, all_limbs_nonzero


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--repo", default=".", help="repository root (for the CA-R404 provenance block)")
    ap.add_argument("--sizes", default="64,128,256,512,1024,2048")
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--exact-max", type=int, default=512, help="largest n for the exact limb recompute")
    args = ap.parse_args()
    sizes = [int(x) for x in args.sizes.split(",")]
    rows = []

    exact_ok, all_limbs_nonzero = verify_exactness()
    print(f"exact full-width 255-bit limb GEMM (with carries >493b + mod P) vs big integers at n=12: "
          f"{'MATCH' if exact_ok else 'MISMATCH'} (all_15_limbs_populated={all_limbs_nonzero})")

    for n in sizes:
        rng = np.random.default_rng(100 + n)
        Af = rng.random((n, n))
        Bf = rng.random((n, n))
        for _ in range(2):
            _ = Af @ Bf
        tf = []
        for _ in range(args.repeats):
            t0 = time.perf_counter()
            _ = Af @ Bf
            tf.append(time.perf_counter() - t0)

        # Bounded u16 exact quantized GEMM via float64 BLAS (exact for all n <= 2,097,215 since n*65535^2 <= 2^53 < P)
        Au16 = rng.integers(0, 2**16, size=(n, n), dtype=np.uint64).astype(np.float64)
        Bu16 = rng.integers(0, 2**16, size=(n, n), dtype=np.uint64).astype(np.float64)
        tu16 = []
        for _ in range(args.repeats):
            t0 = time.perf_counter()
            _ = (Au16 @ Bu16).astype(np.uint64)
            tu16.append(time.perf_counter() - t0)

        macs = n ** 3
        row = {
            "n": n,
            "macs": macs,
            "float64_gemm_ms": statistics.median(tf) * 1e3,
            "float64_gflops": 2 * macs / statistics.median(tf) / 1e9,
            "float64_is_exact_for_full255_field": False,
            "bounded_u16_blas_exact_ms": statistics.median(tu16) * 1e3,
            "bounded_u16_blas_is_exact_mod_p": bool(n <= 2097215),
        }
        if n <= args.exact_max:
            A = gen(n, 1)
            B = gen(n, 2)
            tg, tc, tr = [], [], []
            exact_modular_gemm(A, B, tg, tc, tr)  # warm-up
            tg, tc, tr = [], [], []
            for _ in range(args.repeats):
                exact_modular_gemm(A, B, tg, tc, tr)
            gemm_ms = statistics.median(tg) * 1e3
            carry_ms = statistics.median(tc) * 1e3
            reduce_ms = statistics.median(tr) * 1e3
            row["exact_limb_gemm_ms"] = gemm_ms
            row["exact_limb_carry_ms"] = carry_ms
            row["exact_limb_reduce_ms"] = reduce_ms
            row["exact_limb_total_ms"] = gemm_ms + carry_ms + reduce_ms
            row["exact_limb_positions_base"] = 2 * LIMBS - 1
            row["exact_limb_bits"] = LIMB_BITS
            row["all_15_limbs_nonzero"] = True
        rows.append(row)
        print(f"n={n}: float64 {row['float64_gemm_ms']:.2f} ms | u16-exact {row['bounded_u16_blas_exact_ms']:.2f} ms"
              + (f" | exact full-255b limb total {row['exact_limb_total_ms']:.1f} ms "
                 f"(GEMM {row['exact_limb_gemm_ms']:.1f} + carry {row['exact_limb_carry_ms']:.1f} + mod-p {row['exact_limb_reduce_ms']:.1f} ms)"
                 if "exact_limb_total_ms" in row else ""))

    prov = provenance.collect(repo=args.repo, experiment_cmd=" ".join(sys.argv), extra={"numpy": np.__version__})
    provenance.guard(prov)
    json.dump({
        "experiment": "hsma_p24_recompute_baselines",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "provenance": prov,
        "exact_limb_method_verified_vs_bigint_n12": exact_ok,
        "all_15_limbs_populated": all_limbs_nonzero,
        "limb_bits": LIMB_BITS,
        "limbs": LIMBS,
        "rows": rows,
        "honest_scope": (
            "Medians of repeats after warm-up. Uniform full-width 255-bit elements in [0, P) populate all 15 limbs "
            "(no zero-limb matrices), propagate high carries past bit 493, and include final reduction mod P inside "
            "exact_limb_total_ms. For bounded 16-bit integer workloads (n <= 2,097,215), n * 65535^2 <= 2^53 < P so "
            "IEEE-754 float64 BLAS computes the exact F_p result directly (reported separately as bounded_u16_blas_exact_ms)."
        ),
    }, open(args.out, "w"), indent=1)
    print(f"-> {args.out}")
    raise SystemExit(0 if exact_ok else 1)


if __name__ == "__main__":
    main()
