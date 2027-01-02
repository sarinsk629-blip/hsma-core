#!/usr/bin/env python3
"""HSMA PoUW independent reference verifier (P21, DEF-448).

A SECOND verifier for the GEMM sum-check proof that shares NO code with the
C++ implementation in include/hsma/{pouw,sumcheck,pcs,poseidon,proofserde}.hpp.
It parses the proofserde v1 wire format, re-derives the Fiat-Shamir
transcript, recomputes every commitment, and runs the degree-2 sum-check with
its own field arithmetic and its own Poseidon-3 permutation.

Why it exists: a prover and a verifier that share a bug accept the same wrong
proofs. This verifier is written from the SPECIFICATION (docs/POUW_PROOF_SPEC.md),
and is pinned to the golden vectors that tools/poseidon_vectors.cpp exports.

Usage:
  reference_verifier.py verify   --vectors vectors.json --proof proof.bin --a a.hex --b b.hex --c c.hex [--law sponge|sha2]
  reference_verifier.py selftest --vectors vectors.json
Exit status 0 = ACCEPT, 1 = REJECT, 2 = usage/parse error.
"""
import argparse
import hashlib
import json
import struct
import sys

# ---------------------------------------------------------------------------
# The field: Pallas base field, plain Python integers (no Montgomery form).
# ---------------------------------------------------------------------------
MOD_LIMBS = [0x8c46eb2100000001, 0x224698fc0994a8dd, 0x0000000000000000, 0x4000000000000000]
P = sum(limb << (64 * i) for i, limb in enumerate(MOD_LIMBS))


def fe_from_le(b: bytes):
    """Canonical little-endian 32 bytes -> int in [0, p). None if non-canonical."""
    if len(b) != 32:
        return None
    x = int.from_bytes(b, "little")
    return x if x < P else None


def fe_to_le(x: int) -> bytes:
    return x.to_bytes(32, "little")


def inv2():
    return pow(2, P - 2, P)


INV2 = inv2()


# ---------------------------------------------------------------------------
# Poseidon-3 (t=3, rf=8 -> 4 full + 56 partial + 4 full), from the spec.
# State (s0, s1, s2); x -> x^5 s-box; MDS matrix multiply after each round.
# ---------------------------------------------------------------------------
class Poseidon:
    def __init__(self, rc, mds):
        self.rc = rc
        self.mds = mds

    @staticmethod
    def _sbox(x):
        x2 = (x * x) % P
        x4 = (x2 * x2) % P
        return (x4 * x) % P

    def permute(self, s0, s1, s2):
        rc = self.rc
        k = 0
        def full(s0, s1, s2, k):
            s0 = (s0 + rc[k]) % P
            s1 = (s1 + rc[k + 1]) % P
            s2 = (s2 + rc[k + 2]) % P
            k += 3
            s0 = self._sbox(s0); s1 = self._sbox(s1); s2 = self._sbox(s2)
            return self._mix(s0, s1, s2) + (k,)
        def partial(s0, s1, s2, k):
            s0 = self._sbox((s0 + rc[k]) % P)
            return self._mix(s0, s1, s2) + (k + 1,)
        for _ in range(4):
            s0, s1, s2, k = full(s0, s1, s2, k)
        for _ in range(56):
            s0, s1, s2, k = partial(s0, s1, s2, k)
        for _ in range(4):
            s0, s1, s2, k = full(s0, s1, s2, k)
        return s0, s1, s2

    def _mix(self, s0, s1, s2):
        m = self.mds
        return (
            (m[0][0] * s0 + m[0][1] * s1 + m[0][2] * s2) % P,
            (m[1][0] * s0 + m[1][1] * s1 + m[1][2] * s2) % P,
            (m[2][0] * s0 + m[2][1] * s1 + m[2][2] * s2) % P,
        )


class Dom:
    """Domain-separated two-input Poseidon: poseidon3(d, l, r) = permute(l, r, IV_d).s0."""

    def __init__(self, vectors):
        self.pos = Poseidon([int(x, 16) for x in vectors["poseidon"]["rc"]],
                            [[int(x, 16) for x in row] for row in vectors["poseidon"]["mds"]])
        self.iv = {k: int(v, 16) for k, v in vectors["iv"].items()}
        self.sumcheck = self.iv["HSM_SUMCHECK_v1"]
        self.pouw = self.iv["HSM_POUW_v1"]

    def p3(self, iv, l, r):
        return self.pos.permute(l % P, r % P, iv)[0]

    def chal(self, p0, p1, p2, d, claim):
        """The sum-check round challenge (sumcheck.hpp sc::chal)."""
        t = self.p3(self.sumcheck, p0, p1)
        if d == 2:
            t = self.p3(self.sumcheck, t, p2)
        return self.p3(self.sumcheck, t, claim)

    def fs(self, com_a, com_b, com_c, rows, cols, inner):
        """The GEMM Fiat-Shamir challenges (pouw.hpp fs_challenges, DEF-478).

        BOTH challenges derive from all THREE commitments and the shape. Until
        DEF-478 gamma was a function of comA and comB alone - values the prover
        knows before it chooses the output - so a wrong C with the same fold as
        the true product verified (the external review's attacks 1 and 2).
        """
        s = self.p3(self.pouw, self.p3(self.pouw, rows, cols), inner)
        root = self.p3(self.pouw, self.p3(self.pouw, com_a, com_b), self.p3(self.pouw, com_c, s))
        nonce = 0
        while True:                                   # a zero challenge degenerates the fold
            gamma = self.p3(self.pouw, root, 2 * nonce + 1)
            delta = self.p3(self.pouw, root, 2 * nonce + 2)
            if gamma != 0 and delta != 0:
                return gamma, delta
            nonce += 1

    def sponge_commit(self, evals):
        """pcs::commit — a Poseidon sponge over the array (rate 2, squeeze 1)."""
        s0, s1, s2 = 0, 0, self.sumcheck
        idx = 0
        count = 0
        def absorb(x):
            nonlocal s0, s1, s2, idx, count
            if idx == 0:
                s0 = (s0 + x) % P
            else:
                s1 = (s1 + x) % P
            idx += 1
            if idx == 2:
                s0, s1, s2 = self.pos.permute(s0, s1, s2)
                idx = 0
            count += 1
        for e in evals:
            absorb(e)
        absorb(count)
        absorb(1)
        if idx != 0:
            s0, s1, s2 = self.pos.permute(s0, s1, s2)
            idx = 0
        return s0

    @staticmethod
    def sha2_commit(evals):
        """pouw::commit_sha2 — SHA-256(tag || le32(count) || canonical LE bytes || le64(nonce))."""
        buf = b"HSM_POUW_COMMIT_v2|" + struct.pack("<I", len(evals))
        for e in evals:
            buf += fe_to_le(e)
        nonce = 0
        while True:
            dig = hashlib.sha256(buf + struct.pack("<Q", nonce)).digest()
            x = int.from_bytes(dig, "little")
            if x < P:
                return x
            nonce += 1


def array_commit(dom: Dom, evals, law: str):
    if law == "sha2":
        return Dom.sha2_commit(evals)
    return dom.sponge_commit(evals)


# ---------------------------------------------------------------------------
# The sum-check (sumcheck.hpp) and the GEMM reduction (pouw.hpp).
# ---------------------------------------------------------------------------
def lag2(r, p0, p1, p2):
    """Lagrange evaluation at r of the quadratic through (0,p0),(1,p1),(2,p2)."""
    L0 = ((r - 1) * (r - 2) % P) * INV2 % P
    L1 = r * (2 - r) % P
    L2 = (r * (r - 1) % P) * INV2 % P
    return (p0 * L0 + p1 * L1 + p2 * L2) % P


def verify_sumcheck(dom: Dom, claims, evals, r, fa, fb):
    """sc::verify for d = 2. Returns (ok, reason)."""
    nv = len(r)
    if len(claims) != nv + 1 or len(evals) != nv:
        return False, "transcript arity"
    for i in range(nv):
        p0, p1, p2 = evals[i]
        if (p0 + p1) % P != claims[i]:
            return False, f"round {i}: g(0)+g(1) != claim"
        if dom.chal(p0, p1, p2, 2, claims[i]) != r[i]:
            return False, f"round {i}: challenge not the FS derivation"
        if lag2(r[i], p0, p1, p2) != claims[i + 1]:
            return False, f"round {i}: claim_{i+1} != g(r_i)"
    if fa * fb % P != claims[nv]:
        return False, "final eval fa*fb != claim_nv"
    return True, "ok"


def fold_witness(A, B, rows, cols, inner, gamma, delta):
    """pouw::fold_witness: a[k] = sum_i gamma^i A[i,k], b[k] = sum_j delta^j B[k,j]."""
    a = [0] * inner
    b = [0] * inner
    gp = 1
    for i in range(rows):
        for k in range(inner):
            a[k] = (a[k] + gp * A[i * inner + k]) % P
        gp = gp * gamma % P
    dp = 1
    for j in range(cols):
        for k in range(inner):
            b[k] = (b[k] + dp * B[k * cols + j]) % P
        dp = dp * delta % P
    return a, b


def claim_from_c(C, rows, cols, gamma, delta):
    acc = 0
    gp = 1
    for i in range(rows):
        dp = 1
        for j in range(cols):
            acc = (acc + gp * dp % P * C[i * cols + j]) % P
            dp = dp * delta % P
        gp = gp * gamma % P
    return acc


def direct_eval(arr, r):
    """Multilinear extension of arr evaluated at r (LSB-first variable order)."""
    tot = 0
    nv = len(r)
    for idx, v in enumerate(arr):
        w = 1
        for k in range(nv):
            bit = (idx >> k) & 1
            w = w * (r[k] if bit else (1 - r[k]) % P) % P
        tot = (tot + v * w) % P
    return tot


def kdim(inner):
    nv = 0
    while (1 << nv) < inner:
        nv += 1
    return nv


def pad_to(v, nv):
    out = [0] * (1 << nv)
    for i, x in enumerate(v):
        if i < len(out):
            out[i] = x
    return out


# ---------------------------------------------------------------------------
# proofserde v1 wire format (proofserde.hpp).
# ---------------------------------------------------------------------------
class ProofParseError(Exception):
    pass


class Reader:
    def __init__(self, data):
        self.d = data
        self.off = 0

    def u8(self):
        if self.off + 1 > len(self.d):
            raise ProofParseError("truncated")
        v = self.d[self.off]
        self.off += 1
        return v

    def u32(self):
        if self.off + 4 > len(self.d):
            raise ProofParseError("truncated")
        v = struct.unpack_from("<I", self.d, self.off)[0]
        self.off += 4
        return v

    def fe(self):
        if self.off + 32 > len(self.d):
            raise ProofParseError("truncated")
        x = fe_from_le(self.d[self.off:self.off + 32])
        if x is None:
            raise ProofParseError("non-canonical field element")
        self.off += 32
        return x


def parse_proof(blob, max_nv=24):
    """Returns a dict with every field of GemmProofV2, or raises ProofParseError."""
    R = Reader(blob)
    if len(blob) < 1:
        raise ProofParseError("empty")
    if R.u8() != 1:
        raise ProofParseError("unsupported version")
    rows, cols, inner = R.u32(), R.u32(), R.u32()
    if rows == 0 or cols == 0 or inner == 0:
        raise ProofParseError("zero dimension")
    if rows * inner > 1 << 28 or inner * cols > 1 << 28 or rows * cols > 1 << 28:
        raise ProofParseError("implausible dims")
    com = [R.fe() for _ in range(6)]   # comA comB comC gamma delta claim
    tnv, td = R.u32(), R.u32()
    expect_nv = kdim(inner)
    if td != 2:
        raise ProofParseError("degree must be 2")
    if tnv != expect_nv or expect_nv > max_nv:
        raise ProofParseError("transcript rounds inconsistent with shape")
    t_claims = [R.fe() for _ in range(tnv + 1)]
    t_evals = [[R.fe(), R.fe(), R.fe()] for _ in range(tnv)]
    t_r = [R.fe() for _ in range(tnv)]
    t_fa, t_fb = R.fe(), R.fe()
    onv, od = R.u32(), R.u32()
    if od != 2 or onv != tnv:
        raise ProofParseError("opening dims inconsistent")
    o_claims = [R.fe() for _ in range(onv + 1)]
    o_evals = [[R.fe(), R.fe(), R.fe()] for _ in range(onv)]
    o_fa, o_fb = R.fe(), R.fe()
    expect_len = 221 + 32 * (5 * tnv + 4 * onv + 6)
    if len(blob) != expect_len or R.off != len(blob):
        raise ProofParseError("length not a pure function of the shape")
    return dict(rows=rows, cols=cols, inner=inner, comA=com[0], comB=com[1], comC=com[2],
                gamma=com[3], delta=com[4], claim=com[5], nv=tnv, d=td,
                t_claims=t_claims, t_evals=t_evals, t_r=t_r, t_fa=t_fa, t_fb=t_fb,
                onv=onv, od=od, o_claims=o_claims, o_evals=o_evals, o_fa=o_fa, o_fb=o_fb)


def freivalds_challenges_fs(com_a, com_b, com_c, rows, cols, inner):
    """pouw::freivalds_challenges_fs (DEF-469): x in F_p^cols derived by SHA-256 from the
    three commitments and the shape (rejection-sampled into the field)."""
    seed = hashlib.sha256(b"HSM_FREIVALDS_SEED_v1|" + rows.to_bytes(4, "little") + cols.to_bytes(4, "little")
                          + inner.to_bytes(4, "little") + fe_to_le(com_a) + fe_to_le(com_b) + fe_to_le(com_c)).digest()
    base = hashlib.sha256(b"HSM_FREIVALDS_CHAL_v1|" + seed)
    out = []
    for j in range(cols):
        hj = base.copy()
        hj.update(j.to_bytes(4, "little"))
        nonce = 0
        while True:
            h = hj.copy()
            h.update(nonce.to_bytes(8, "little"))
            v = int.from_bytes(h.digest(), "little")
            if v < P:
                out.append(v)
                break
            nonce += 1
    return out

def verify_freivalds(A, B, C, rows, cols, inner, x):
    """pouw::verify_freivalds_at: C*x == A*(B*x), row by row."""
    if len(x) != cols:
        return False
    br = [sum(B[k * cols + j] * x[j] for j in range(cols)) % P for k in range(inner)]
    for i in range(rows):
        abr = sum(A[i * inner + k] * br[k] for k in range(inner)) % P
        cr = sum(C[i * cols + j] * x[j] for j in range(cols)) % P
        if abr != cr:
            return False
    return True

def verify_blob(dom: Dom, blob, A, B, C, law="sponge", max_nv=24):
    """The full verify_gemm_v2 chain, re-implemented. Returns (ok, reason)."""
    try:
        pf = parse_proof(blob, max_nv=max_nv)
    except ProofParseError as e:
        return False, f"parse: {e}"
    rows, cols, inner = pf["rows"], pf["cols"], pf["inner"]
    # (0) shape gate
    if len(A) != rows * inner or len(B) != inner * cols or len(C) != rows * cols:
        return False, "shape gate"
    # (1) commitment cross-checks
    if pf["comA"] != array_commit(dom, A, law):
        return False, "comA mismatch"
    if pf["comB"] != array_commit(dom, B, law):
        return False, "comB mismatch"
    if pf["comC"] != array_commit(dom, C, law):
        return False, "comC mismatch"
    # (2) FS recompute: the proof's gamma/delta MUST equal the derivation
    g, d = dom.fs(pf["comA"], pf["comB"], pf["comC"], rows, cols, inner)
    if g != pf["gamma"] or d != pf["delta"]:
        return False, "gamma/delta are not the FS derivation"
    # (3) output binding
    if pf["claim"] != claim_from_c(C, rows, cols, g, d):
        return False, "claim != folded output"
    # (4) sumcheck. P22 (DEF-457): the transcript's INITIAL claim must BE the output
    # claim — the one check the P21 verifier omitted. sc::verify(T, C) in the C++
    # takes the output claim as its argument and refuses when claims[0] != C; the
    # Python checked the output binding and the transcript separately and never
    # joined them, so a proof whose sum-check was honest for A x B but whose
    # claim was the fold of a FALSE C' was accepted (reproduced on the P21
    # baseline under both commitment laws).
    if pf["t_claims"][0] != pf["claim"]:
        return False, "initial sumcheck claim != output claim"
    ok, why = verify_sumcheck(dom, pf["t_claims"], pf["t_evals"], pf["t_r"], pf["t_fa"], pf["t_fb"])
    if not ok:
        return False, f"sumcheck: {why}"
    # (5) opening at T.r agrees with the transcript
    if pf["o_claims"][0] != pf["t_claims"][0]:
        return False, "opening claim != transcript claim"
    for i in range(pf["onv"]):
        p0, p1, p2 = pf["o_evals"][i]
        if (p0 + p1) % P != pf["o_claims"][i]:
            return False, f"opening round {i} failed"
        if lag2(pf["t_r"][i], p0, p1, p2) != pf["o_claims"][i + 1]:
            return False, f"opening round {i} lagrange failed"
    if pf["o_fa"] * pf["o_fb"] % P != pf["o_claims"][pf["onv"]]:
        return False, "opening final mismatch"
    if pf["o_fa"] != pf["t_fa"] or pf["o_fb"] != pf["t_fb"]:
        return False, "opening evals disagree with transcript"
    # (6) witness binding: fold the verifier's own A, B and compare
    a, b = fold_witness(A, B, rows, cols, inner, g, d)
    nv = pf["nv"]
    ap, bp = pad_to(a, nv), pad_to(b, nv)
    if pf["t_fa"] != direct_eval(ap, pf["t_r"]) or pf["t_fb"] != direct_eval(bp, pf["t_r"]):
        return False, "witness binding"
    # (7) THE DIRECT CHECK (DEF-479): Freivalds C*x = A*(B*x) with x derived by SHA-256
    # from the three commitments. While the verifier holds A, B and C it checks the
    # product itself, through algebra independent of the sumcheck and a hash
    # independent of Poseidon.
    x = freivalds_challenges_fs(pf["comA"], pf["comB"], pf["comC"], rows, cols, inner)
    if not verify_freivalds(A, B, C, rows, cols, inner, x):
        return False, "direct check (Freivalds)"
    return True, "ACCEPT"


def selftest(vectors_path):
    """Check every primitive against the golden vectors."""
    v = json.load(open(vectors_path))
    dom = Dom(v)
    fails = 0
    def check(cond, msg):
        nonlocal fails
        if not cond:
            print(f"  FAIL {msg}")
            fails += 1
    assert P == int(v["p"], 16), "field modulus"
    for vec in v["poseidon3"]:
        out = dom.p3(dom.iv[_dom_of(vec["dom"])], vec["l"], vec["r"])
        check(out == int(vec["out"], 16), f"poseidon3 {vec}")
    for vec in v["sponge_commit"]:
        check(dom.sponge_commit(vec["evals"]) == int(vec["commit"], 16), f"sponge {vec['evals']}")
    for vec in v["sha2_commit"]:
        check(Dom.sha2_commit(vec["evals"]) == int(vec["commit"], 16), f"sha2 {vec['evals']}")
    for vec in v["fs"]:
        g, d = dom.fs(vec["comA"], vec["comB"], vec["comC"], vec["rows"], vec["cols"], vec["inner"])
        check(g == int(vec["gamma"], 16) and d == int(vec["delta"], 16), f"fs {vec}")
    for vec in v["gemm"]:
        blob = bytes.fromhex(vec["blob_hex"])
        A = _hex_to_fe(vec["a_hex"]); B = _hex_to_fe(vec["b_hex"]); C = _hex_to_fe(vec["c_hex"])
        ok, why = verify_blob(dom, blob, A, B, C)
        check(ok, f"gemm n={vec['n']}: {why}")
    print(f"reference_verifier selftest: {'ALL PASS' if fails == 0 else f'{fails} FAILURES'}")
    return fails == 0


# domain index -> tag name (the generated registry order)
def _dom_of(i):
    return ["HSM_MSSC_VOTE_v1", "HSM_ORDER_v1", "HSM_DEC_SHARE_v2", "HSM_TX_AUTH_v1", "HSM_BEACON_MSG_v1",
            "HSM_BEACON_OUT_v1", "HSM_CERT_v1", "HSM_BIND_v1", "HSM_SORTITION_v1", "HSM_PEERSEED_v1",
            "HSM_FOLD_v1", "HSM_CYCLEFOLD_v1", "HSM_DIGEST_v1", "HSM_PT_v1", "HSM_MODEL_v1", "HSM_DEM_v1",
            "HSM_TXID_v1", "HSM_AEAD_AES", "HSM_AEAD_CHACHA", "IV_STATE_NODE", "IV_STATE_LEAF", "IV_ORDER",
            "IV_DECREE", "IV_WEIGHT", "IV_CONTACT", "IV_REVOCATION", "IV_TABLE_REG", "IV_SEED", "IV_IDENT",
            "IV_CONFLICT", "IV_TXID", "IV_BREAKER", "IV_FIDELITY", "HSM_SUMCHECK_v1", "HSM_POUW_v1",
            "HSM_SHARD_v1", "HSM_ATTN_v1"][i]


def _hex_to_fe(h):
    # the vectors file prints each element as canonical BIG-endian hex (tools/poseidon_vectors.cpp)
    out = []
    for i in range(0, len(h), 64):
        x = int(h[i:i + 64], 16)
        if x >= P:
            raise SystemExit("non-canonical element in input hex")
        out.append(x)
    return out


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    st = sub.add_parser("selftest")
    st.add_argument("--vectors", required=True)
    vf = sub.add_parser("verify")
    vf.add_argument("--vectors", required=True)
    vf.add_argument("--proof", required=True)
    vf.add_argument("--a", required=True)
    vf.add_argument("--b", required=True)
    vf.add_argument("--c", required=True)
    vf.add_argument("--law", default="sponge", choices=["sponge", "sha2"])
    vf.add_argument("--max-nv", type=int, default=24, choices=range(0, 28))
    args = ap.parse_args()
    if args.cmd == "selftest":
        sys.exit(0 if selftest(args.vectors) else 1)
    dom = Dom(json.load(open(args.vectors)))
    blob = open(args.proof, "rb").read()
    A = _hex_to_fe(open(args.a).read().strip())
    B = _hex_to_fe(open(args.b).read().strip())
    C = _hex_to_fe(open(args.c).read().strip())
    ok, why = verify_blob(dom, blob, A, B, C, law=args.law, max_nv=args.max_nv)
    print(("ACCEPT" if ok else "REJECT") + f" {why}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
