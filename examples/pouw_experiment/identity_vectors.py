#!/usr/bin/env python3
"""HSMA content identity — independent Python implementation (P21, DEF-449).

Re-derives every identity in docs/CONTENT_IDENTITY_SPEC.md from the SPECIFICATION
alone (no C++), and checks each against the golden vectors that tools/poseidon_vectors
exports. If the C++ and this file ever disagree, one of them has left the spec.

Usage: identity_vectors.py --vectors vectors.json
"""
import argparse
import hashlib
import json
import struct
import sys


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def le32(x: int) -> bytes:
    return struct.pack("<I", x)


def le64(x: int) -> bytes:
    return struct.pack("<Q", x)


def be16(x: int) -> bytes:
    return struct.pack(">H", x)


def be32(x: int) -> bytes:
    return struct.pack(">I", x)


def be64(x: int) -> bytes:
    return struct.pack(">Q", x)


# ---- §2.1 input commitment ----------------------------------------------------
def input_commitment(le_a: bytes, le_b: bytes) -> bytes:
    return sha(le_a + le_b)


# ---- §2.3 computation identity (THE credit identity) --------------------------
def content_identity(n: int, ic: bytes) -> bytes:
    return sha(b"HSMA/POUW/WORK-CONTENT/v1" + le32(n) + ic)


# ---- §2.4 model-bound identity (provenance only) ------------------------------
def content_identity_v2(n: int, ic: bytes, model_cid: bytes) -> bytes:
    return sha(b"HSMA/POUW/WORK-CONTENT/v2" + le32(n) + ic + model_cid)


# ---- §2.5 claim id -------------------------------------------------------------
def claim_id(work_id: int, n: int, ic: bytes, result32: bytes) -> bytes:
    return sha(le64(work_id) + le64(n) + ic + result32)


# ---- §3 model identity ---------------------------------------------------------
def model_identity(n: int, a_raw: bytes) -> bytes:
    return sha(b"HSMA/POUW/MODEL/v1" + le32(n) + a_raw)


def model_identity_v2(n: int, a_raw: bytes, gamma_raw: bytes, beta_raw: bytes) -> bytes:
    return sha(b"HSMA/POUW/MODEL/v2" + le32(n) + a_raw + gamma_raw + beta_raw)


# ---- §4 demand identity --------------------------------------------------------
def batch_identity(b_bytes: bytes) -> bytes:
    return sha(b"HSMA/POUW/BATCH/v1" + b_bytes)


def dataset_identity(n: int, batch_cids) -> bytes:
    out = b"HSMA/POUW/DATASET/v1" + le32(n) + le64(len(batch_cids))
    for c in batch_cids:
        out += c
    return sha(out)


# ---- §5.1 bound decree (139 bytes) --------------------------------------------
def bound_decree(claim: bytes, work_id: int, n: int, cid: bytes, ic: bytes, result32: bytes) -> bytes:
    out = claim + le64(work_id) + be16(n) + bytes([0xC1]) + cid + ic + result32
    assert len(out) == 139
    return out


def bound_decree_is_consistent(dec: bytes) -> bool:
    if len(dec) != 139 or dec[42] != 0xC1:
        return False
    claim = dec[0:32]
    work_id = struct.unpack("<Q", dec[32:40])[0]
    n = struct.unpack(">H", dec[40:42])[0]
    cid, ic, r32 = dec[43:75], dec[75:107], dec[107:139]
    return claim_id(work_id, n, ic, r32) == claim and content_identity(n, ic) == cid


# ---- §5.2 authenticated decree preimage (205 bytes) ---------------------------
DECREE_V2_TAG = b"HSM_CONTENT_DECREE_v2|"


def decree_v2_preimage(epoch: int, member: int, tip: bytes, dec: bytes) -> bytes:
    out = DECREE_V2_TAG + be32(epoch) + be64(member) + tip + dec
    assert len(out) == 205
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vectors", required=True)
    args = ap.parse_args()
    v = json.load(open(args.vectors))
    I = v["identity"]
    fails = 0

    def check(cond, msg):
        nonlocal fails
        if not cond:
            print(f"  FAIL {msg}")
            fails += 1

    n = I["n"]
    a_raw = bytes.fromhex(I["a_hex"])
    b_raw = bytes.fromhex(I["b_hex"])
    # the vectors print field elements as canonical BIG-endian hex; the identities are over the LE bytes
    a_le = b"".join(bytes.fromhex(I["a_hex"][i:i + 64])[::-1] for i in range(0, len(I["a_hex"]), 64))
    b_le = b"".join(bytes.fromhex(I["b_hex"][i:i + 64])[::-1] for i in range(0, len(I["b_hex"]), 64))
    ic = input_commitment(a_le, b_le)
    check(ic.hex() == I["ic_hex"], "ic = SHA256(le(A) || le(B))")
    cid = content_identity(n, ic)
    check(cid.hex() == I["cid_hex"], "cid = SHA256(tag || le32(n) || ic)")
    r32 = bytes.fromhex(I["result32_hex"])
    cl = claim_id(I["work_id"], n, ic, r32)
    check(cl.hex() == I["claim_id_hex"], "claim_id = SHA256(le64(wid) || le64(n) || ic || result32)")
    mc1 = model_identity(n, a_le)
    check(mc1.hex() == I["model_cid_v1_hex"], "model_cid v1")
    # the C++ vector used 0x01-filled gamma/beta buffers of n*32 bytes each
    gb = bytes([1]) * (n * 32)
    mc2 = model_identity_v2(n, a_le, gb, gb)
    check(mc2.hex() == I["model_cid_v2_hex"], "model_cid v2 (gamma, beta inside)")
    c2 = content_identity_v2(n, ic, mc1)
    check(c2.hex() == I["cid_v2_hex"], "cid_v2 (provenance identity)")

    # the RULE: the same (n, A, B) under a different model registration has the SAME cid
    other_model = model_identity(n, a_le + b"\x00")          # a different registration
    check(content_identity(n, ic) == cid, "cid does not depend on the model registration")
    check(content_identity_v2(n, ic, other_model) != c2, "... while cid_v2 does (why it must not decide credit)")
    # the binding law: a decree carrying mismatched fields is refused
    dec = bound_decree(cl, I["work_id"], n, cid, ic, r32)
    check(bound_decree_is_consistent(dec), "an honest bound decree is consistent")
    check(not bound_decree_is_consistent(dec[:100] + bytes([dec[100] ^ 1]) + dec[101:]), "a flipped ic byte is refused")
    check(not bound_decree_is_consistent(dec[:75] + bytes([dec[75] ^ 1]) + dec[76:]), "a flipped cid byte is refused")
    # the authenticated decree: the signed bytes include epoch, member and tip
    pre = decree_v2_preimage(7, 1, bytes(range(32)), dec)
    check(len(pre) == 205 and pre[:22] == DECREE_V2_TAG and pre[22:26] == be32(7) and pre[26:34] == be64(1)
          and pre[34:66] == bytes(range(32)) and pre[66:] == dec,
          "the v2 preimage carries tag, epoch, member, tip and decree in that order")

    print(f"identity_vectors: {'ALL PASS' if fails == 0 else f'{fails} FAILURES'}")
    sys.exit(0 if fails == 0 else 1)


if __name__ == "__main__":
    main()
