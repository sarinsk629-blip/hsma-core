#!/usr/bin/env python3
"""
HSMA :: layernorm_survey.py - P17: the REPRODUCIBLE numerical survey for the
certified LayerNorm law (DEF-433 v2 / DEF-434).

The external audit's ask, verbatim: "commit a standalone script and
deterministic seed, with a JSON receipt containing the maximum error,
distribution of errors and the input domain. That would make the accuracy
claim independently reproducible."

THE LAW UNDER SURVEY (the Python mirror of include/hsma/usefulchain.hpp
layernorm_row_bytes, DEF-433 v2 / DEF-434 — conventional affine-free
LayerNorm, exact integers):
    mu    = floor((2*T + n) / (2*n))                    (round-half-up, true floor)
    d_i   = s_i - mu
    den   = sum(d_i^2) + n                              (epsilon = 1 per element)
    R     = isqrt(n * den * 2^32)                       (the 2^32-precision root)
    out_i = floor((2 * 2^15 * d_i * n * 2^16 + R) / (2 * R))

THE REFERENCE: float64 conventional LayerNorm with the same epsilon = 1:
    y_i = (s_i - mean(s)) / sqrt(var_pop(s) + 1),  scaled by 2^15.

THE DOMAIN SURVEYED: 200 deterministic rows (seed 7) at transformer widths
n in {32, 64, 128, 256}, inputs uniform in [-2^21, 2^21] (the model band:
pixels x int8 accumulations stay under ~2^21).

DISCLOSED UP FRONT: tiny rows (n = 4, small values) deviate more — the
integer mean's rounding is material there; the law is EXACT regardless and
this survey quantifies the realistic-width relation.

Run: python3 layernorm_survey.py --repo . [--runs 200]
Output: receipts/receipt_layernorm_survey.json (+ the per-row deviations
array, fully regenerable from the seed).
"""
import argparse
import hashlib
import json
import math
import random
import re
import sys
import time

sys.path.insert(0, __file__.rsplit("/", 1)[0] or ".")
import provenance  # CA-R404


def fd(a, b):
    """TRUE floor division (Python semantics; the C++ law implements this)."""
    return a // b


def layernorm_row_v2(s):
    """The certified law, exact integers — the mirror of usefulchain.hpp."""
    n = len(s)
    tot = sum(s)
    mu = fd(2 * tot + n, 2 * n)
    d = [x - mu for x in s]
    DOMAIN = 1 << 32
    if any(abs(x) >= DOMAIN for x in d):
        return [0] * n
    den = sum(x * x for x in d) + n
    r_arg = n * den * (1 << 32)
    r = r_arg
    while True:                      # Newton, floor (== math.isqrt)
        nxt = (r + r_arg // r) // 2
        if nxt >= r:
            break
        r = nxt
    return [fd(2 * (1 << 15) * x * (n << 16) + r, 2 * r) for x in d]


def layernorm_row_float64(s, eps=1.0):
    """The float64 reference: conventional affine-free LayerNorm at scale 2^15."""
    n = len(s)
    mu = sum(s) / n
    d = [x - mu for x in s]
    var = sum(x * x for x in d) / n + eps
    r = math.sqrt(var)
    return [x / r * (1 << 15) for x in d]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=200)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--repo", default=".")
    ap.add_argument("--receipt", default="receipts/receipt_layernorm_survey.json")
    ap.add_argument("--node-bin", default="")
    ap.add_argument("--node-cmd", default="(no node: a pure-numerical survey)")
    ap.add_argument("--build-type", default="MinSizeRel")
    args = ap.parse_args()

    widths = [32, 64, 128, 256]
    rng = random.Random(args.seed)
    rows = []
    for i in range(args.runs):
        n = widths[i % len(widths)]
        row = [rng.randint(-(1 << 21), (1 << 21)) for _ in range(n)]
        rows.append((i, n, row))

    print(f"== the certified-LayerNorm numerical survey (DEF-434; seed {args.seed}, {args.runs} rows) ==")
    per_row = []
    devs = []
    worst = None
    t0 = time.time()
    for (i, n, row) in rows:
        out_int = layernorm_row_v2(row)
        out_f = layernorm_row_float64(row)
        dev = max(abs(a - b) for a, b in zip(out_int, out_f))
        devs.append(dev)
        per_row.append({"row": i, "n": n, "max_abs_dev_lsb": round(dev, 4)})
        if worst is None or dev > worst["max_abs_dev_lsb"]:
            worst = per_row[-1]
    elapsed = time.time() - t0

    devs_sorted = sorted(devs)
    def pct(p):
        k = min(len(devs_sorted) - 1, int(p * len(devs_sorted)))
        return round(devs_sorted[k], 4)
    max_dev = round(devs_sorted[-1], 4)
    histogram = {"p50": pct(0.50), "p90": pct(0.90), "p95": pct(0.95), "p99": pct(0.99), "max": max_dev}

    claim_holds = max_dev <= 1.0
    prov = provenance.collect(repo=args.repo, node_bin=args.node_bin,
                              build_type=args.build_type, node_cmd=args.node_cmd,
                              experiment_cmd=" ".join(sys.argv),
                              extra={"survey": {
                                  "seed": args.seed,
                                  "runs": args.runs,
                                  "widths": widths,
                                  "input_domain": "uniform integer in [-2^21, 2^21] (the model band)",
                                  "reference": "float64 conventional affine-free LayerNorm, epsilon = 1, scaled 2^15",
                              }})
    provenance.guard(prov)
    receipt = {
        "experiment": "hsma_p16_layernorm_numerical_survey",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "software_commit": prov["git_commit"],
        "law": "DEF-433 v2 / DEF-434: conventional affine-free LayerNorm, exact integers "
               "(mu floor-half-up; den = SS + n, epsilon = 1 per element; "
               "R = isqrt(n*den*2^32); out = round-half-up(2^15 * d_i * n * 2^16 / R))",
        "claim_under_survey": "max deviation vs the float64 reference <= 1 LSB at scale 2^15 "
                              "over transformer-width rows",
        "domain_surveyed": {"widths": widths, "runs": args.runs, "seed": args.seed,
                            "input_domain": "[-2^21, 2^21] integer"},
        "results": {
            "max_abs_dev_lsb": max_dev,
            "distribution_lsb": histogram,
            "claim_holds": claim_holds,
            "worst_row": worst,
            "elapsed_s": round(elapsed, 3),
        },
        "per_row_deviations": per_row,
        "gates": [
            {"gate": "G1 the survey ran the declared row count with the declared seed", "pass": len(per_row) == args.runs},
            {"gate": "G2 the <= 1 LSB claim HOLDS over the surveyed domain", "pass": claim_holds},
            {"gate": "G3 the per-row deviations are committed (independently regenerable from the seed)", "pass": len(per_row) > 0},
        ],
        "verdict": ("SURVEY REPRODUCIBLE: the <= 1 LSB claim HOLDS over 200 transformer-width "
                    "rows at seed %d — the certified integer law tracks the float64 reference "
                    "within one quantization step at realistic widths; tiny rows deviate more "
                    "(the integer mean's rounding), disclosed in the DEC register." % args.seed
                    if claim_holds else "VERDICT: the claim does NOT hold — the law must be revised"),
        "honest_scope": {
            "what_this_proves": "the integer law tracks float64 within 1 LSB at transformer widths, "
                                "deterministically, with the full deviation table committed",
            "what_this_does_NOT_prove": "tiny-width rows (the mean rounding is material); "
                                        "model ACCURACY (a certified law defines the computation, "
                                        "it does not certify a trained model's quality)",
            "api_key": "REDACTED (policy: never stored or logged)"},
        "provenance": prov,
    }
    out = json.dumps(receipt, indent=1)
    if re.search(r"hsma_[0-9a-f]{20,}", out):
        raise SystemExit("FATAL: receipt contains an API-key pattern — refusing to write")
    with open(args.receipt, "w") as f:
        f.write(out)
    print(f"   max |dev| = {max_dev} LSB | p50/p95/p99 = {histogram['p50']}/{histogram['p95']}/{histogram['p99']}"
          f" | claim_holds = {claim_holds} ({elapsed:.1f} s)")
    print(f"   receipt -> {args.receipt}")
    for g in receipt["gates"]:
        print(f"   [{'PASS' if g['pass'] else 'FAIL'}] {g['gate']}")
    sys.exit(0 if claim_holds else 1)


if __name__ == "__main__":
    main()
