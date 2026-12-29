#!/usr/bin/env python3
"""
HSMA :: layernorm_survey.py - P17: the REPRODUCIBLE numerical survey for the
certified LayerNorm law (DEF-433 v2 / DEF-434).

The external audit's ask, verbatim: "commit a standalone script and
deterministic seed, with a JSON receipt containing the maximum error,
distribution of errors and the input domain. That would make the accuracy
claim independently reproducible."

The audit's follow-up, verbatim: "200 random rows are not a comprehensive
numerical proof ... The small-width and boundary cases deserve separate
testing." — the survey therefore records THREE domains, each separately:

  1. transformer_widths (UNCHANGED: seed 7, 200 rows): n in {32, 64, 128, 256},
     inputs uniform in [-2^21, 2^21] (the model band: pixels x int8
     accumulations stay under ~2^21). max/p50/p90/p95/p99, the per-row table,
     gates G1-G3 and the verdict keep their original keys and numbers.
  2. small_widths (seed 17, 200 rows): n in {2, 3, 4, 8, 16}, the SAME input
     band. max/p50/p90/p99, the per-row table, the worst row AND the relative
     error (max abs deviation / the float reference's max |value| in the row,
     in percent, plus the max over rows). Whether the <= 1 LSB claim holds is
     MEASURED and stated as found — never assumed in either direction.
  3. boundary (deterministic CONSTRUCTED rows, no RNG, each named): the
     variance floor (all-equal rows -> zeros), single spikes at 2^21 and
     2^32-1, the max-magnitude rows, the in-domain large-spread row (every
     |s_i| < 2^32 while |delta| >= 2^32 — computed, NOT degenerate), the
     domain edge (an element of exactly +-2^32 -> the DEGENERATE all-zero
     marker), the trivial widths n = 1 and n = 2, and the disclosed
     small-VALUE rows (the integer mean's rounding is material there).

THE LAW UNDER SURVEY (the Python mirror of include/hsma/usefulchain.hpp
layernorm_row_bytes, DEF-433 v2 / DEF-434 — conventional affine-free
LayerNorm, exact integers):
    degenerate  a row with any INPUT |s_i| >= 2^32 -> every output 0 (the
                stated marker; the C++ law tests the INPUTS, not the deltas)
    mu    = floor((2*T + n) / (2*n))                    (round-half-up, true floor)
    d_i   = s_i - mu
    den   = sum(d_i^2) + n                              (epsilon = 1 per element)
    R     = isqrt(n * den * 2^32)                       (the 2^32-precision root)
    out_i = floor((2 * 2^15 * d_i * n * 2^16 + R) / (2 * R))

THE REFERENCE: float64 conventional LayerNorm with the same epsilon = 1:
    y_i = (s_i - mean(s)) / sqrt(var_pop(s) + 1),  scaled by 2^15.
It exists ONLY in this Python survey (DEC-090: the C++ core is float-free).

DISCLOSED UP FRONT: the deviation from the float64 reference is driven by
the integer mean's rounding (up to 0.5 in input units) relative to the row's
SPREAD, not by the width alone: rows with a large spread track float64 within
about half an LSB at every width, while rows of small values / tiny spread
deviate by thousands of LSB. Both are measured below and neither is hidden.

Run: python3 layernorm_survey.py --repo . [--runs 200] [--small-runs 200]
         [--fixtures /tmp/ln_boundary_fixtures.json]
Output: receipts/receipt_layernorm_survey.json (+ the per-row deviation
arrays, fully regenerable from the seeds). --fixtures ADDITIONALLY writes the
C++ conformance fixtures (every boundary row + 6 random in-domain rows, seed
23) to a path OUTSIDE the repository.
"""
import argparse
import hashlib
import json
import math
import os
import random
import re
import sys
import time

sys.path.insert(0, __file__.rsplit("/", 1)[0] or ".")
import provenance  # CA-R404


def fd(a, b):
    """TRUE floor division (Python semantics; the C++ law implements this)."""
    return a // b


def layernorm_row_degenerate(s):
    """Mirror of usefulchain.hpp layernorm_row_degenerate(): DEGENERATE when
    any INPUT |s_i| >= 2^32 (the whole row then outputs the all-zero marker)."""
    return len(s) == 0 or any(abs(x) >= (1 << 32) for x in s)


def layernorm_row_v2(s):
    """The certified law, exact integers — the mirror of usefulchain.hpp."""
    n = len(s)
    tot = sum(s)
    mu = fd(2 * tot + n, 2 * n)
    d = [x - mu for x in s]
    DOMAIN = 1 << 32
    # DEGENERATE tests the INPUTS s_i (|s_i| >= 2^32) — the C++ law tests inputs, NOT deltas
    # (an in-domain row with a large spread may have |delta| >= 2^32 and is still computed).
    if any(abs(x) >= DOMAIN for x in s):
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
    """The float64 reference: conventional affine-free LayerNorm at scale 2^15.
    Python-survey ONLY (DEC-090: never in the float-free C++ core)."""
    n = len(s)
    mu = sum(s) / n
    d = [x - mu for x in s]
    var = sum(x * x for x in d) / n + eps
    r = math.sqrt(var)
    return [x / r * (1 << 15) for x in d]


def survey_rows(rows, relative=False):
    """Row-by-row deviation of the integer law vs the float64 reference.
    rows: [(index, n, [ints])] -> (per_row, devs, worst_row_entry, elapsed_s)."""
    per_row = []
    devs = []
    worst = None
    t0 = time.time()
    for (i, n, row) in rows:
        out_int = layernorm_row_v2(row)
        out_f = layernorm_row_float64(row)
        dev = max(abs(a - b) for a, b in zip(out_int, out_f))
        devs.append(dev)
        entry = {"row": i, "n": n, "max_abs_dev_lsb": round(dev, 4)}
        if relative:
            fmax = max(abs(b) for b in out_f)
            entry["float_max_abs"] = round(fmax, 4)
            entry["relative_error_pct"] = round(dev / fmax * 100.0, 6) if fmax > 0 else None
        per_row.append(entry)
        if worst is None or dev > worst["max_abs_dev_lsb"]:
            worst = entry
    return per_row, devs, worst, time.time() - t0


def distribution(devs):
    """The deviation distribution in LSB (same quantiles for every domain)."""
    devs_sorted = sorted(devs)
    def pct(p):
        k = min(len(devs_sorted) - 1, int(p * len(devs_sorted)))
        return round(devs_sorted[k], 4)
    max_dev = round(devs_sorted[-1], 4)
    return {"p50": pct(0.50), "p90": pct(0.90), "p95": pct(0.95), "p99": pct(0.99), "max": max_dev}


def boundary_rows():
    """The CONSTRUCTED boundary rows (deterministic, NO RNG), each named.
    expect: "zero"       integer AND float outputs are all zero,
            "nonzero"    computed in domain, outputs not all zero,
            "degenerate" an INPUT |s_i| >= 2^32 -> the all-zero DEGENERATE marker."""
    B = 1 << 32                 # the domain edge itself
    M = B - 1                   # the largest IN-DOMAIN magnitude
    K21 = 1 << 21
    rows = []

    def add(group, name, description, row, expect):
        rows.append({"group": group, "name": name, "description": description,
                     "row": row, "expect": expect})

    # 1. the variance floor (den = n): all-equal rows -> all zero (asserted)
    for n in (4, 64):
        for v in (7, -7):
            add("variance_floor", f"all_equal_n{n}_v{v:+d}",
                f"[{v}] * {n}: every delta = 0, den = n (the epsilon floor)", [v] * n, "zero")
    # 2. single spikes [K, 0, 0, ...] / [-K, 0, ...]
    for n in (4, 64, 256):
        for K, kname in ((K21, "2^21"), (M, "2^32-1")):
            for sign, sname in ((1, "pos"), (-1, "neg")):
                row = [0] * n
                row[0] = sign * K
                add("single_spike", f"spike_{sname}_K{kname}_n{n}",
                    f"[{'+' if sign > 0 else '-'}({kname}), 0, 0, ...] (n = {n})", row, "nonzero")
    # 3. the max-magnitude rows
    for n in (4, 64):
        add("max_magnitude", f"all_max_pos_n{n}",
            f"[2^32-1] * {n}: all equal at the largest in-domain magnitude", [M] * n, "zero")
        add("max_magnitude", f"all_max_neg_n{n}",
            f"[-(2^32-1)] * {n}: all equal, negative (the TRUE-floor mean at scale)", [-M] * n, "zero")
        add("max_magnitude", f"alternating_max_n{n}",
            "[2^32-1, -(2^32-1), 2^32-1, ...] (the full domain width in one row)",
            [M if k % 2 == 0 else -M for k in range(n)], "nonzero")
    # 4. the in-domain large-spread row: every |s_i| < 2^32 yet |delta| >= 2^32 —
    #    the degenerate test must be on the INPUTS (the mirror bug this pins)
    spread = [M, M - 1, M - 2, -M]
    spread_mu = fd(2 * sum(spread) + len(spread), 2 * len(spread))
    add("large_spread_in_domain", "large_spread_in_domain_n4",
        "[2^32-1, 2^32-2, 2^32-3, -(2^32-1)]: every |s_i| < 2^32 (in domain) while "
        f"max |delta| = {max(abs(x - spread_mu) for x in spread)} >= 2^32 — computed, NOT degenerate",
        spread, "nonzero")
    # 5. the domain edge: exactly +-2^32 -> DEGENERATE (the all-zero marker)
    add("domain_edge", "domain_edge_pos_2^32_n4",
        "[2^32, 2^32-2, 2^32-3, -(2^32-1)]: one element exactly +2^32 (the edge, |s| >= 2^32)",
        [B, M - 1, M - 2, -M], "degenerate")
    add("domain_edge", "domain_edge_neg_-2^32_n4",
        "[2^32-1, 2^32-2, 2^32-3, -2^32]: one element exactly -2^32 (the edge, |s| >= 2^32)",
        [M, M - 1, M - 2, -B], "degenerate")
    # 6. the trivial widths
    add("trivial_widths", "n1_v7", "[7]: n = 1, delta = 0", [7], "zero")
    add("trivial_widths", "n1_max_neg",
        "[-(2^32-1)]: n = 1 at the largest in-domain magnitude (the TRUE-floor mean)", [-M], "zero")
    for a in (1, 7, K21, M):
        add("trivial_widths", f"n2_symmetric_a{a}", f"[{a}, -{a}]: T = 0, mu = 0", [a, -a], "nonzero")
    # 7. small VALUES (the header's disclosed case): the integer mean's rounding is material
    add("small_values_disclosed", "audit_example_10_0_0_0",
        "[10, 0, 0, 0]: the external audit's own example (pinned in test_step80 as "
        "[51290, -21981, -21981, -21981])", [10, 0, 0, 0], "nonzero")
    add("small_values_disclosed", "small_values_5_5_6_5",
        "[5, 5, 6, 5]: a tiny spread — the integer mean (5) against the exact mean (5.25)",
        [5, 5, 6, 5], "nonzero")
    return rows


def evaluate_boundary_row(r):
    """One boundary row -> (receipt record, the integer outputs)."""
    row = r["row"]
    n = len(row)
    degenerate = layernorm_row_degenerate(row)
    out_int = layernorm_row_v2(row)
    rec = {
        "name": r["name"], "group": r["group"], "n": n, "description": r["description"],
        "input_summary": {"min": min(row), "max": max(row), "sum": sum(row),
                          "distinct": len(set(row)), "nonzero": sum(1 for x in row if x)},
        "degenerate": degenerate,
        "expected": r["expect"],
        "int_all_zero": all(o == 0 for o in out_int),
        "output_summary": {"min": min(out_int), "max": max(out_int),
                           "nonzero": sum(1 for o in out_int if o)},
    }
    if n <= 8:
        rec["output"] = list(out_int)
    if degenerate:
        rec["max_abs_dev_lsb"] = None
        rec["float_all_zero"] = None
        rec["all_zero_agrees"] = None
        rec["float_reference"] = ("NOT compared: outside the certified domain — the all-zero output "
                                  "is the DEGENERATE marker, not a normalization result")
        rec["expectation_holds"] = rec["int_all_zero"]
    else:
        out_f = layernorm_row_float64(row)
        dev = max(abs(a - b) for a, b in zip(out_int, out_f))
        fmax = max(abs(b) for b in out_f)
        rec["max_abs_dev_lsb"] = round(dev, 4)
        rec["float_max_abs"] = round(fmax, 4)
        rec["relative_error_pct"] = round(dev / fmax * 100.0, 6) if fmax > 0 else None
        rec["float_all_zero"] = all(b == 0.0 for b in out_f)
        rec["all_zero_agrees"] = rec["int_all_zero"] == rec["float_all_zero"]
        if r["expect"] == "zero":
            rec["expectation_holds"] = rec["int_all_zero"] and rec["float_all_zero"]
        else:
            rec["expectation_holds"] = not rec["int_all_zero"]
    return rec, out_int


def random_fixture_rows(seed=23):
    """6 additional random IN-DOMAIN rows (seed 23) at n = 5, 7, 65 — two each."""
    rng = random.Random(seed)
    out = []
    for i, n in enumerate((5, 7, 65, 5, 7, 65)):
        row = [rng.randint(-(1 << 21), (1 << 21)) for _ in range(n)]
        out.append((f"random_n{n}_seed{seed}_{i // 3}", n, row))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=200)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--small-runs", type=int, default=200)
    ap.add_argument("--small-seed", type=int, default=17)
    ap.add_argument("--fixtures", default="",
                    help="ALSO write the C++ conformance fixtures (every boundary row + 6 random "
                         "in-domain rows, seed 23) to this path, which must be OUTSIDE the repository")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--receipt", default="receipts/receipt_layernorm_survey.json")
    ap.add_argument("--node-bin", default="")
    ap.add_argument("--node-cmd", default="(no node: a pure-numerical survey)")
    ap.add_argument("--build-type", default="MinSizeRel")
    args = ap.parse_args()

    INPUT_DOMAIN = "[-2^21, 2^21] integer"
    REFERENCE = ("float64 conventional affine-free LayerNorm, epsilon = 1, scaled 2^15 "
                 "(Python survey only — DEC-090: the C++ core is float-free)")

    # ── domain 1: transformer widths (generation UNCHANGED: seed, widths, band) ──
    widths = [32, 64, 128, 256]
    rng = random.Random(args.seed)
    rows = []
    for i in range(args.runs):
        n = widths[i % len(widths)]
        row = [rng.randint(-(1 << 21), (1 << 21)) for _ in range(n)]
        rows.append((i, n, row))

    print(f"== the certified-LayerNorm numerical survey (DEF-434; seed {args.seed}, {args.runs} rows) ==")
    per_row, devs, worst, elapsed = survey_rows(rows)
    histogram = distribution(devs)
    max_dev = histogram["max"]
    claim_holds = max_dev <= 1.0

    # ── domain 2: small widths (own seed, own stream, the SAME input band) ──
    small_widths = [2, 3, 4, 8, 16]
    srng = random.Random(args.small_seed)
    small_rows = []
    for i in range(args.small_runs):
        n = small_widths[i % len(small_widths)]
        row = [srng.randint(-(1 << 21), (1 << 21)) for _ in range(n)]
        small_rows.append((i, n, row))
    s_per_row, s_devs, s_worst, s_elapsed = survey_rows(small_rows, relative=True)
    s_hist = distribution(s_devs)
    s_max = s_hist["max"]
    s_claim = s_max <= 1.0
    s_rel = [(e["relative_error_pct"], e) for e in s_per_row if e["relative_error_pct"] is not None]
    s_rel_max, s_rel_worst = max(s_rel, key=lambda t: t[0]) if s_rel else (None, None)
    s_over = [e for e in s_per_row if e["max_abs_dev_lsb"] > 1.0]
    s_by_width = {}
    for n in small_widths:
        w = [e["max_abs_dev_lsb"] for e in s_per_row if e["n"] == n]
        s_by_width[n] = {"rows": len(w), "max_abs_dev_lsb": max(w) if w else None,
                         "rows_exceeding_1_lsb": sum(1 for x in w if x > 1.0)}
    if s_claim:
        s_statement = (f"the <= 1 LSB claim HOLDS over the small-width domain (n in {small_widths}, "
                       f"seed {args.small_seed}, {args.small_runs} rows, inputs in [-2^21, 2^21]): "
                       f"max |dev| = {s_max} LSB. SCOPE: this band gives every row a large spread, "
                       f"which makes the integer mean's <= 0.5 rounding immaterial; it does NOT "
                       f"describe rows of small values or tiny spread (see boundary_domain)")
    else:
        s_statement = (f"the <= 1 LSB claim does NOT hold over the small-width domain (n in "
                       f"{small_widths}, seed {args.small_seed}, {args.small_runs} rows, inputs in "
                       f"[-2^21, 2^21]): max |dev| = {s_max} LSB over {len(s_over)} row(s) exceeding "
                       f"1 LSB — DISCLOSED, not hidden (the <= 1 LSB claim is certified for "
                       f"transformer widths only)")

    # ── domain 3: the CONSTRUCTED boundary rows (no RNG) ──
    b_rows = boundary_rows()
    b_records = []
    b_fixtures = []
    t0 = time.time()
    for r in b_rows:
        rec, out_int = evaluate_boundary_row(r)
        if r["expect"] == "zero":
            # the variance-floor law: an all-equal row MUST normalize to all zeros
            assert rec["int_all_zero"], f"boundary row {r['name']} must be all-zero, got {out_int[:8]}"
        b_records.append(rec)
        b_fixtures.append({"name": r["name"], "n": len(r["row"]), "input": list(r["row"]),
                           "output": list(out_int), "degenerate": rec["degenerate"]})
    b_elapsed = time.time() - t0
    b_in_domain = [x for x in b_records if not x["degenerate"]]
    b_max_dev = max(x["max_abs_dev_lsb"] for x in b_in_domain)
    b_over = [x["name"] for x in b_in_domain if x["max_abs_dev_lsb"] > 1.0]
    b_groups = {}
    for x in b_records:
        b_groups[x["group"]] = b_groups.get(x["group"], 0) + 1
    boundary_ok = (len(b_records) == len(b_rows)
                   and all(x["expectation_holds"] for x in b_records)
                   and all(x["all_zero_agrees"] for x in b_in_domain))
    small_recorded = (len(s_per_row) == args.small_runs
                      and all(k in s_hist for k in ("p50", "p90", "p99", "max"))
                      and s_rel_max is not None)

    # ── the C++ conformance fixtures (written OUTSIDE the repository only, and
    #    only AFTER the provenance guard below: a refused run writes nothing) ──
    fixtures_block = {"written": False,
                      "note": "not written this run — pass --fixtures PATH (outside the repository) "
                              "to write every boundary row + 6 random in-domain rows (seed 23)"}
    f_out = None
    if args.fixtures:
        f_rows = list(b_fixtures)
        f_random = []
        for (name, n, row) in random_fixture_rows():
            deg = layernorm_row_degenerate(row)
            out_int = layernorm_row_v2(row)
            out_f = layernorm_row_float64(row)
            assert not deg, f"random fixture row {name} must be in domain"
            f_rows.append({"name": name, "n": n, "input": row, "output": out_int, "degenerate": deg})
            f_random.append({"name": name, "n": n, "degenerate": deg,
                             "max_abs_dev_lsb": round(max(abs(a - b) for a, b in zip(out_int, out_f)), 4)})
        repo_real = os.path.realpath(args.repo)
        fix_real = os.path.realpath(args.fixtures)
        if fix_real == repo_real or fix_real.startswith(repo_real + os.sep):
            raise SystemExit("FATAL: the fixtures file must be written OUTSIDE the repository "
                             f"({args.fixtures} is inside {repo_real})")
        f_out = json.dumps(f_rows, indent=1) + "\n"
        if re.search(r"hsma_[0-9a-f]{20,}", f_out):
            raise SystemExit("FATAL: fixtures contain an API-key pattern — refusing to write")
        fixtures_block = {"written": True, "path": args.fixtures, "rows": len(f_rows),
                          "boundary_rows": len(b_fixtures), "random_rows": len(f_random),
                          "random_seed": 23, "sha256": hashlib.sha256(f_out.encode()).hexdigest(),
                          "random_rows_detail": f_random}

    prov = provenance.collect(repo=args.repo, node_bin=args.node_bin,
                              build_type=args.build_type, node_cmd=args.node_cmd,
                              experiment_cmd=" ".join(sys.argv),
                              extra={"survey": {
                                  "seed": args.seed,
                                  "runs": args.runs,
                                  "widths": widths,
                                  "input_domain": "uniform integer in [-2^21, 2^21] (the model band)",
                                  "reference": "float64 conventional affine-free LayerNorm, epsilon = 1, scaled 2^15",
                                  "small_widths": {"seed": args.small_seed, "runs": args.small_runs,
                                                   "widths": small_widths, "input_domain": INPUT_DOMAIN},
                                  "boundary": "deterministic constructed rows (no RNG)",
                              }})
    provenance.guard(prov)
    if f_out is not None:
        with open(args.fixtures, "w") as f:
            f.write(f_out)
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
        "small_width_domain": {
            "widths": small_widths, "runs": args.small_runs, "seed": args.small_seed,
            "input_domain": INPUT_DOMAIN, "reference": REFERENCE,
            "results": {
                "max_abs_dev_lsb": s_max,
                "distribution_lsb": s_hist,
                "claim_holds": s_claim,
                "claim_statement": s_statement,
                "rows_exceeding_1_lsb": s_over,
                "by_width": {str(n): s_by_width[n] for n in small_widths},
                "worst_row": s_worst,
                "relative_error_pct": {
                    "definition": "max_abs_dev_lsb / max(|float64 reference value| in the row) * 100",
                    "max_over_rows": s_rel_max,
                    "worst_row": s_rel_worst,
                },
                "elapsed_s": round(s_elapsed, 3),
            },
            "per_row_deviations": s_per_row,
        },
        "boundary_domain": {
            "construction": "deterministic CONSTRUCTED rows (no RNG), each named",
            "reference": REFERENCE,
            "rows_recorded": len(b_records),
            "rows_by_group": b_groups,
            "degenerate_rows": [x["name"] for x in b_records if x["degenerate"]],
            "variance_floor_rows_all_zero": all(x["int_all_zero"] and x["float_all_zero"]
                                                for x in b_records if x["group"] == "variance_floor"),
            "max_abs_dev_lsb_in_domain": b_max_dev,
            "rows_exceeding_1_lsb": b_over,
            "elapsed_s": round(b_elapsed, 3),
            "rows": b_records,
        },
        "fixtures": fixtures_block,
        "gates": [
            {"gate": "G1 the survey ran the declared row count with the declared seed", "pass": len(per_row) == args.runs},
            {"gate": "G2 the <= 1 LSB claim HOLDS over the surveyed domain", "pass": claim_holds},
            {"gate": "G3 the per-row deviations are committed (independently regenerable from the seed)", "pass": len(per_row) > 0},
            {"gate": "G4 the small-width deviation is RECORDED with its distribution and relative error "
                     "(a DISCLOSURE gate — it does NOT assert the <= 1 LSB claim for small widths; "
                     "that claim's own measured verdict is small_width_domain.results.claim_holds)",
             "pass": small_recorded},
            {"gate": "G5 the boundary rows are RECORDED and every constructed expectation holds "
                     "(all-equal rows all-zero in integer AND float; the in-domain large-spread row "
                     "computed, NOT degenerate; the +-2^32 domain-edge rows degenerate with the "
                     "all-zero marker; integer and float agree on all-zero wherever compared)",
             "pass": boundary_ok},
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
            "small_width_claim": s_statement,
            "boundary_disclosure": "rows of small values / tiny spread deviate from float64 by "
                                   "thousands of LSB (the integer mean rounds to a whole input "
                                   "unit) — an exact property of the certified law, disclosed in "
                                   "the usefulchain.hpp header and measured in boundary_domain",
            "api_key": "REDACTED (policy: never stored or logged)"},
        "provenance": prov,
    }
    out = json.dumps(receipt, indent=1)
    if re.search(r"hsma_[0-9a-f]{20,}", out):
        raise SystemExit("FATAL: receipt contains an API-key pattern — refusing to write")
    with open(args.receipt, "w") as f:
        f.write(out)
    print(f"   transformer widths {widths}: max |dev| = {max_dev} LSB | "
          f"p50/p90/p95/p99 = {histogram['p50']}/{histogram['p90']}/{histogram['p95']}/{histogram['p99']}"
          f" | claim_holds = {claim_holds} ({elapsed:.1f} s)")
    print(f"   small widths {small_widths} (seed {args.small_seed}, {args.small_runs} rows): "
          f"max |dev| = {s_max} LSB | p50/p90/p99 = {s_hist['p50']}/{s_hist['p90']}/{s_hist['p99']}"
          f" | max relative error = {s_rel_max} % | claim_holds = {s_claim} | "
          f"{len(s_over)} row(s) > 1 LSB ({s_elapsed:.1f} s)")
    print(f"   boundary: {len(b_records)} constructed rows ({len(b_in_domain)} compared to float64, "
          f"{len(b_records) - len(b_in_domain)} degenerate) | max |dev| in domain = {b_max_dev} LSB | "
          f"{len(b_over)} row(s) > 1 LSB: {b_over}")
    if fixtures_block["written"]:
        print(f"   fixtures -> {fixtures_block['path']} ({fixtures_block['rows']} rows: "
              f"{fixtures_block['boundary_rows']} boundary + {fixtures_block['random_rows']} random, "
              f"sha256 {fixtures_block['sha256'][:16]}...)")
    print(f"   receipt -> {args.receipt}")
    for g in receipt["gates"]:
        print(f"   [{'PASS' if g['pass'] else 'FAIL'}] {g['gate']}")
    sys.exit(0 if all(g["pass"] for g in receipt["gates"]) else 1)


if __name__ == "__main__":
    main()
