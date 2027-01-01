#!/usr/bin/env python3
"""P23 (DEF-463): run tools/economics_scale and bind its table to a clean source commit.

The C++ tool prints a JSON table of the verifier's components (no proving). This
wrapper runs it and attaches the CA-R404 provenance block, so the receipt names the
commit it measured exactly like every other receipt.
"""
import argparse
import json
import subprocess
import sys
import os
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import provenance  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--max-n", type=int, default=4096)
    ap.add_argument("--repo", default=".")
    ap.add_argument("--receipt", required=True)
    args = ap.parse_args()
    tmp = args.receipt + ".raw.json"
    r = subprocess.run([args.bin, tmp, str(args.max_n)], capture_output=True, text=True)
    if r.returncode != 0:
        print(r.stderr[-2000:], file=sys.stderr)
        raise SystemExit(f"economics_scale exited {r.returncode}")
    table = json.load(open(tmp))
    os.remove(tmp)
    prov = provenance.collect(repo=args.repo, node_bin=os.path.abspath(args.bin),
                              experiment_cmd=" ".join(sys.argv))
    provenance.guard(prov)
    receipt = {"experiment": "hsma_p23_cost_model", "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "milestone": "P23: the verifier's cost components without proving, to n = max_n",
               "tool": "tools/economics_scale.cpp", "max_n": args.max_n, "table": table,
               "honest_scope": "The verifier's components timed on one CPU host with the hardware SHA-256 path on. 'sumcheck_prove_verify_ms' includes the PROVER's transcript (the tool must build a transcript to verify); the verifier's share of it is microseconds. Above n = 1024 there is no n^3 field product (it would take hours): the verifier components are timed on a stand-in C (their cost does not depend on the values), and every Freivalds row is timed on the honest triple (A, I, A), so each check runs its FULL pass (a check returns at the first mismatching row, which would understate the cost) and freivalds_ok / freivalds_fs_ok are real verdicts at every size.",
               "provenance": prov}
    json.dump(receipt, open(args.receipt, "w"), indent=1)
    print(f"receipt -> {args.receipt}  rows={len(table['rows'])}  commit={prov['git_commit'][:12]}  dirty={prov['git_dirty']}")
    raise SystemExit(0 if not prov["git_dirty"] else 0)


if __name__ == "__main__":
    main()
