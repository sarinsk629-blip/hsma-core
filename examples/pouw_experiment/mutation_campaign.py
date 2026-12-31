#!/usr/bin/env python3
"""HSMA PoUW proof mutation campaign (P21, DEF-449).

Takes VALID proof blobs and applies every mutation class from the P21 roadmap
(P1.4), then checks that BOTH verifiers reject:
  - the C++ verifier (via tools/mutation_driver: exit 0 = ACCEPT, 1 = REJECT)
  - the independent Python reference verifier (reference_verifier.py)

Any mutation that either verifier ACCEPTS is a soundness defect and is
reported as such. The campaign also checks AGREEMENT: the two verifiers must
give the same verdict on every mutated input.

Usage: mutation_campaign.py --vectors vectors.json --driver ./mutation_driver --out report.json
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
import struct

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reference_verifier as rv

FE = 32
HDR = 1 + 12 + 192          # version(1) + dims(12) + 6 fe (192)


def layout(nv):
    """Byte offsets of every field in the blob for a transcript with nv rounds."""
    o = HDR
    L = {}
    L["comA"], L["comB"], L["comC"] = 13, 13 + 32, 13 + 64
    L["gamma"], L["delta"], L["claim"] = 13 + 96, 13 + 128, 13 + 160
    L["t_hdr"] = o
    o += 8
    L["t_claims"] = [o + FE * i for i in range(nv + 1)]
    o += FE * (nv + 1)
    L["t_evals"] = [[o + FE * (3 * i + k) for k in range(3)] for i in range(nv)]
    o += FE * 3 * nv
    L["t_r"] = [o + FE * i for i in range(nv)]
    o += FE * nv
    L["t_fa"], L["t_fb"] = o, o + FE
    o += 2 * FE
    L["o_hdr"] = o
    o += 8
    L["o_claims"] = [o + FE * i for i in range(nv + 1)]
    o += FE * (nv + 1)
    L["o_evals"] = [[o + FE * (3 * i + k) for k in range(3)] for i in range(nv)]
    o += FE * 3 * nv
    L["o_fa"], L["o_fb"] = o, o + FE
    o += 2 * FE
    assert o == 221 + FE * (9 * nv + 6), (o, nv)
    return L


def fe_at(b, off):
    return int.from_bytes(b[off:off + FE], "little")


def put_fe(b, off, v):
    return b[:off] + (v % (1 << 256)).to_bytes(FE, "little") + b[off + FE:]


def fe_mutations(b, off, label):
    """Single-field-element mutations at `off`."""
    v = fe_at(b, off)
    return [
        (f"{label} +1", put_fe(b, off, v + 1)),
        (f"{label} -1", put_fe(b, off, v - 1)),
        (f"{label} zero", put_fe(b, off, 0)),
        (f"{label} one", put_fe(b, off, 1)),
        (f"{label} =p (non-canonical)", put_fe(b, off, rv.P)),
        (f"{label} =2^255", put_fe(b, off, 1 << 255)),
        (f"{label} =2^256-1", put_fe(b, off, (1 << 256) - 1)),
        (f"{label} byte-flip b0", b[:off] + bytes([b[off] ^ 1]) + b[off + 1:]),
        (f"{label} byte-flip b31", b[:off + 31] + bytes([b[off + 31] ^ 0x80]) + b[off + 32:]),
    ]


def u32_at(b, off):
    return int.from_bytes(b[off:off + 4], "little")


def put_u32(b, off, v):
    return b[:off] + (v & 0xFFFFFFFF).to_bytes(4, "little") + b[off + 4:]


def all_mutations(b, nv):
    """Yield (name, mutated_bytes)."""
    L = layout(nv)
    # --- structural ---
    yield ("version 0", bytes([0]) + b[1:])
    yield ("version 2", bytes([2]) + b[1:])
    yield ("version 255", bytes([255]) + b[1:])
    for name, off in (("rows", 1), ("cols", 5), ("inner", 9)):
        yield (f"{name} 0", put_u32(b, off, 0))
        yield (f"{name} +1", put_u32(b, off, u32_at(b, off) + 1))
        yield (f"{name} -1", put_u32(b, off, u32_at(b, off) - 1))
        yield (f"{name} x2", put_u32(b, off, u32_at(b, off) * 2))
        yield (f"{name} 0xFFFFFFFF", put_u32(b, off, 0xFFFFFFFF))
        yield (f"{name} 0x10000000", put_u32(b, off, 1 << 28))
    yield ("T.d = 1", put_u32(b, L["t_hdr"] + 4, 1))
    yield ("T.d = 0", put_u32(b, L["t_hdr"] + 4, 0))
    yield ("T.d = 3", put_u32(b, L["t_hdr"] + 4, 3))
    yield ("T.nv -1", put_u32(b, L["t_hdr"], nv - 1))
    yield ("T.nv +1", put_u32(b, L["t_hdr"], nv + 1))
    yield ("T.nv 0", put_u32(b, L["t_hdr"], 0))
    yield ("T.nv 25", put_u32(b, L["t_hdr"], 25))
    yield ("O.nv +1", put_u32(b, L["o_hdr"], nv + 1))
    yield ("O.nv -1", put_u32(b, L["o_hdr"], nv - 1))
    yield ("O.d = 1", put_u32(b, L["o_hdr"] + 4, 1))
    yield ("truncated by 1", b[:-1])
    yield ("truncated by 32", b[:-32])
    yield ("truncated to header", b[:HDR + 8])
    yield ("truncated to 0", b"")
    yield ("extended by 1 (trailing byte)", b + b"\x00")
    yield ("extended by 32", b + bytes(32))
    yield ("extended by 33", b + bytes(33))
    # --- every field element, independently ---
    for name in ("comA", "comB", "comC", "gamma", "delta", "claim"):
        yield from fe_mutations(b, L[name], name)
    for i, off in enumerate(L["t_claims"]):
        yield from fe_mutations(b, off, f"T.claims[{i}]")
    for i, offs in enumerate(L["t_evals"]):
        for k in range(3):
            yield from fe_mutations(b, offs[k], f"T.evals[{i}][{k}]")
    for i, off in enumerate(L["t_r"]):
        yield from fe_mutations(b, off, f"T.r[{i}]")
    yield from fe_mutations(b, L["t_fa"], "T.fa")
    yield from fe_mutations(b, L["t_fb"], "T.fb")
    for i, off in enumerate(L["o_claims"]):
        yield from fe_mutations(b, off, f"O.claims[{i}]")
    for i, offs in enumerate(L["o_evals"]):
        for k in range(3):
            yield from fe_mutations(b, offs[k], f"O.evals[{i}][{k}]")
    yield from fe_mutations(b, L["o_fa"], "O.fa")
    yield from fe_mutations(b, L["o_fb"], "O.fb")
    # --- reordered / swapped messages ---
    a, c = L["t_evals"][0][0], L["t_evals"][0][1]
    yield ("swap T.evals[0][0] <-> [0][1]", b[:a] + b[c:c + FE] + b[a + FE:c] + b[a:a + FE] + b[c + FE:])
    if nv >= 2:
        a0, a1 = L["t_evals"][0][0], L["t_evals"][1][0]
        blk = 3 * FE
        yield ("swap round 0 <-> round 1 evals", b[:a0] + b[a1:a1 + blk] + b[a0 + blk:a1] + b[a0:a0 + blk] + b[a1 + blk:])
        r0, r1 = L["t_r"][0], L["t_r"][1]
        yield ("swap T.r[0] <-> T.r[1]", b[:r0] + b[r1:r1 + FE] + b[r0 + FE:r1] + b[r0:r0 + FE] + b[r1 + FE:])
    # the "valid proof, another claim's inputs" class is handled by the caller
    # (input substitution), since the blob itself is unchanged.


def run_driver(driver, blob, a_path, b_path, c_path, law="sponge"):
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(blob)
        p = f.name
    try:
        r = subprocess.run([driver, p, a_path, b_path, c_path, law], capture_output=True, text=True, timeout=60)
        return r.returncode == 0, r.stdout.strip()
    finally:
        os.unlink(p)


# ---------------------------------------------------------------------------
# P22 (DEF-457): COORDINATED attacks. A single-field mutation cannot produce a
# proof that is internally consistent under a LIE; these can. Each is built
# here in Python from the spec (the prover side), so the expected verdict is
# derived independently of the C++.
# ---------------------------------------------------------------------------
def forged_output_proof(dom, A, B, C, nv, law, lie="element"):
    """A proof whose sum-check is HONEST for A x B but whose output claim is the
    fold of a FALSE C'. lie = 'element' (one element changed) | 'swap' (two
    elements swapped) | 'shift' (every element +1)."""
    rows = cols = inner = int(round(len(A) ** 0.5))
    Cp = list(C)
    if lie == "element":
        Cp[7] = (Cp[7] + 1) % rv.P
    elif lie == "swap":
        Cp[0], Cp[1] = Cp[1], Cp[0]
    elif lie == "shift":
        Cp = [(x + 1) % rv.P for x in Cp]
    comA, comB = rv.array_commit(dom, A, law), rv.array_commit(dom, B, law)
    comC = rv.array_commit(dom, Cp, law)
    g, d = dom.fs(comA, comB, comC, rows, cols, inner)
    claim = rv.claim_from_c(Cp, rows, cols, g, d)                   # the LIE
    a, b = rv.fold_witness(A, B, rows, cols, inner, g, d)
    ap_, bp_ = rv.pad_to(a, nv), rv.pad_to(b, nv)
    # the honest degree-2 sum-check over the TRUE product (the Python prover)
    claims = [sum(x * y % P_ for x, y in zip(ap_, bp_)) % P_]
    evals, rs, fa, fb = [], [], None, None
    aa, bb = ap_, bp_
    for i in range(nv):
        h = len(aa) // 2
        p0 = sum(aa[2 * j] * bb[2 * j] for j in range(h)) % P_
        p1 = sum(aa[2 * j + 1] * bb[2 * j + 1] for j in range(h)) % P_
        p2 = sum(((2 * aa[2 * j + 1] - aa[2 * j]) % P_) * ((2 * bb[2 * j + 1] - bb[2 * j]) % P_) for j in range(h)) % P_
        r = dom.chal(p0, p1, p2, 2, claims[-1])
        evals.append((p0, p1, p2)); rs.append(r)
        claims.append(rv.lag2(r, p0, p1, p2))
        omr = (1 - r) % P_
        aa = [(aa[2 * j] * omr + aa[2 * j + 1] * r) % P_ for j in range(h)]
        bb = [(bb[2 * j] * omr + bb[2 * j + 1] * r) % P_ for j in range(h)]
    fa, fb = aa[0], bb[0]
    return serialize_proof(rows, cols, inner, comA, comB, comC, g, d, claim,
                           claims, evals, rs, fa, fb, claims, evals, fa, fb), Cp


P_ = rv.P


def serialize_proof(rows, cols, inner, comA, comB, comC, gamma, delta, claim,
                    t_claims, t_evals, t_r, t_fa, t_fb, o_claims, o_evals, o_fa, o_fb):
    out = bytearray()
    out += bytes([1]) + struct.pack("<III", rows, cols, inner)
    for x in (comA, comB, comC, gamma, delta, claim):
        out += rv.fe_to_le(x)
    nv = len(t_r)
    out += struct.pack("<II", nv, 2)
    for c in t_claims:
        out += rv.fe_to_le(c)
    for e in t_evals:
        for x in e:
            out += rv.fe_to_le(x)
    for r in t_r:
        out += rv.fe_to_le(r)
    out += rv.fe_to_le(t_fa) + rv.fe_to_le(t_fb)
    out += struct.pack("<II", nv, 2)
    for c in o_claims:
        out += rv.fe_to_le(c)
    for e in o_evals:
        for x in e:
            out += rv.fe_to_le(x)
    out += rv.fe_to_le(o_fa) + rv.fe_to_le(o_fb)
    assert len(out) == 221 + 32 * (9 * nv + 6), (len(out), nv)
    return bytes(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vectors", required=True)
    ap.add_argument("--driver", required=True)
    ap.add_argument("--out", default=None)
    ap.add_argument("--law", default="sponge", choices=["sponge", "sha2"])
    ap.add_argument("--section", default="gemm", help="the vectors key holding the proofs to mutate (gemm | gemm_sha2)")
    args = ap.parse_args()

    vecs = json.load(open(args.vectors))
    dom = rv.Dom(vecs)
    tmp = tempfile.mkdtemp()
    results = []
    total = 0
    accepted_any = []
    disagreements = []
    for g in vecs[args.section]:
        blob = bytes.fromhex(g["blob_hex"])
        nv = rv.kdim(g["n"])
        a_path, b_path, c_path = (os.path.join(tmp, x) for x in ("a.hex", "b.hex", "c.hex"))
        open(a_path, "w").write(g["a_hex"]); open(b_path, "w").write(g["b_hex"]); open(c_path, "w").write(g["c_hex"])
        A, B, C = (rv._hex_to_fe(g[k]) for k in ("a_hex", "b_hex", "c_hex"))
        # the unmutated proof must be ACCEPTED by both
        ok_py, why_py = rv.verify_blob(dom, blob, A, B, C, law=args.law)
        ok_cxx, why_cxx = run_driver(args.driver, blob, a_path, b_path, c_path, args.law)
        assert ok_py and ok_cxx, ("baseline not accepted", ok_py, why_py, ok_cxx, why_cxx)
        # input-substitution class: valid proof, tampered arrays
        inputs = [
            ("input A element+1", [A[i] + 1 if i == 0 else A[i] for i in range(len(A))], B, C),
            ("input B element+1", A, [B[i] + 1 if i == 0 else B[i] for i in range(len(B))], C),
            ("input C element+1", A, B, [C[i] + 1 if i == 0 else C[i] for i in range(len(C))]),
            ("input C last element+1", A, B, [C[i] + 1 if i == len(C) - 1 else C[i] for i in range(len(C))]),
            ("input A truncated", A[:-1], B, C),
            ("input C extended", A, B, C + [0]),
            ("inputs swapped (B as A)", B, A, C),
        ]
        for name, A2, B2, C2 in inputs:
            total += 1
            ok_py, why_py = rv.verify_blob(dom, blob, A2, B2, C2, law=args.law)
            def hx(arr):
                return "".join(x.to_bytes(32, "little").hex() for x in arr)
            open(a_path, "w").write(hx(A2)); open(b_path, "w").write(hx(B2)); open(c_path, "w").write(hx(C2))
            ok_cxx, why_cxx = run_driver(args.driver, blob, a_path, b_path, c_path, args.law)
            rec = {"n": g["n"], "mutation": name, "py": ok_py, "cxx": ok_cxx, "why_py": why_py, "why_cxx": why_cxx}
            results.append(rec)
            if ok_py or ok_cxx:
                accepted_any.append(rec)
            if ok_py != ok_cxx:
                disagreements.append(rec)
        open(a_path, "w").write(g["a_hex"]); open(b_path, "w").write(g["b_hex"]); open(c_path, "w").write(g["c_hex"])
        # ---- P22: the COORDINATED class — a false output with an honest transcript ----
        Ctrue = list(C)
        for lie in ("element", "swap", "shift"):
            blob2, Cp = forged_output_proof(dom, A, B, Ctrue, rv.kdim(g["n"]), args.law, lie)
            total += 1
            ok_py, why_py = rv.verify_blob(dom, blob2, A, B, Cp, law=args.law)
            def hx(arr):
                return "".join(x.to_bytes(32, "little").hex() for x in arr)
            open(c_path, "w").write(hx(Cp))
            ok_cxx, why_cxx = run_driver(args.driver, blob2, a_path, b_path, c_path, args.law)
            rec = {"n": g["n"], "mutation": f"COORDINATED forged output ({lie})", "py": ok_py, "cxx": ok_cxx,
                   "why_py": why_py, "why_cxx": why_cxx, "coordinated": True}
            results.append(rec)
            if ok_py or ok_cxx:
                accepted_any.append(rec)
            if ok_py != ok_cxx:
                disagreements.append(rec)
            open(c_path, "w").write(g["c_hex"])
        # blob mutations
        for name, m in all_mutations(blob, nv):
            total += 1
            ok_py, why_py = rv.verify_blob(dom, m, A, B, C, law=args.law)
            ok_cxx, why_cxx = run_driver(args.driver, m, a_path, b_path, c_path, args.law)
            rec = {"n": g["n"], "mutation": name, "py": ok_py, "cxx": ok_cxx, "why_py": why_py, "why_cxx": why_cxx}
            results.append(rec)
            if ok_py or ok_cxx:
                accepted_any.append(rec)
            if ok_py != ok_cxx:
                disagreements.append(rec)

    # CA-R404: the receipt names the exact source commit and refuses a dirty tree
    import provenance
    prov = provenance.collect(repo=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."),
                              experiment_cmd=" ".join(sys.argv),
                              extra={"driver": os.path.abspath(args.driver), "vectors_sha256": __import__("hashlib").sha256(open(args.vectors, "rb").read()).hexdigest()})
    provenance.guard(prov)
    report = {
        "experiment": "hsma_p21_mutation_campaign",
        "timestamp_utc": __import__("time").strftime("%Y-%m-%dT%H:%M:%SZ", __import__("time").gmtime()),
        "software_commit": prov["git_commit"],
        "provenance": prov,
        "law": args.law,
        "proof_section": args.section,
        "mutations_run": total,
        "accepted_by_any": len(accepted_any),
        "verifier_disagreements": len(disagreements),
        "accepted": accepted_any,
        "disagreements": disagreements,
        "results": results,
    }
    print(f"mutations run: {total}")
    print(f"accepted by either verifier: {len(accepted_any)}")
    for r in accepted_any:
        print(f"  ACCEPTED  n={r['n']} {r['mutation']}  py={r['py']} cxx={r['cxx']}  ({r['why_py']} | {r['why_cxx']})")
    print(f"verifier disagreements: {len(disagreements)}")
    for r in disagreements:
        print(f"  DISAGREE  n={r['n']} {r['mutation']}  py={r['py']} cxx={r['cxx']}  ({r['why_py']} | {r['why_cxx']})")
    if args.out:
        json.dump(report, open(args.out, "w"), indent=1)
    sys.exit(0 if not accepted_any and not disagreements else 1)


if __name__ == "__main__":
    main()
