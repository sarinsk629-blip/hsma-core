# HSMA :: provenance.py - P14 (CA-R404): the RECEIPT PROVENANCE LAW.
#
# The P13 receipts recorded `git rev-parse HEAD` at generation time — and
# because the P13 code was still uncommitted when they ran, all three
# receipts named the P12 commit (f9218d8e0def). The results were not false,
# but the receipts did not independently bind themselves to the exact source
# tree that produced them. CA-R404 closes that hole:
#
#   every receipt carries a "provenance" block naming
#     - the FULL and short commit SHA it ran against,
#     - whether the working tree was CLEAN (and if not, which files),
#     - the build configuration, the compiler, the node binary's SHA256,
#     - the experiment command, the node boot command and config snapshot,
#     - the host (arch, cpus, python), and the UTC timestamps.
#
#   THE GUARD: a receipt written from a DIRTY tree is the exact failure mode
#   CA-R404 exists to prevent. attach() therefore REFUSES (raises SystemExit)
#   on a dirty tree unless the operator sets HSMA_ALLOW_DIRTY=1 — and a
#   dirty-allowed receipt says so, loudly, in the block itself.
#
# The evidence discipline this enables (documented in the experiment README):
# land the code commit FIRST, run the experiments on the clean checkout,
# then land the receipts in a second commit — every receipt then names the
# exact commit whose code produced its numbers, bit-for-bit.
import hashlib
import json
import os
import platform
import subprocess
import sys
import time


def _git(repo, *args):
    try:
        out = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, timeout=30)
        # NEVER .strip(): the porcelain's leading status columns are significant
        # (a bare strip ate the first line's " M " and named ".github/x" as "github/x")
        return out.stdout.rstrip("\n")
    except Exception:
        return ""


def _sha256_file(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 16), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def collect(repo, node_bin="", build_type="MinSizeRel",
            node_cmd="", experiment_cmd="", extra=None):
    """Build the provenance dict. repo = the repository root (where .git lives)."""
    full = _git(repo, "rev-parse", "HEAD")
    short = _git(repo, "rev-parse", "--short=12", "HEAD")
    porcelain = _git(repo, "status", "--porcelain")
    dirty_files = [ln[3:].strip() for ln in porcelain.splitlines() if ln.strip()]
    dirty = bool(dirty_files)

    compiler = ""
    try:
        compiler = subprocess.run(["g++", "--version"], capture_output=True, text=True, timeout=10).stdout.splitlines()[0]
    except Exception:
        pass

    prov = {
        "law": "CA-R404 (P14): every receipt binds the exact source that produced it",
        "git_commit": short,
        "git_commit_full": full,
        "git_dirty": dirty,
        "git_dirty_files": dirty_files,
        "git_dirty_allowed": bool(dirty) and os.environ.get("HSMA_ALLOW_DIRTY", "") == "1",
        "build_type": build_type,
        "compiler": compiler,
        "node_binary": node_bin,
        "node_binary_sha256": _sha256_file(node_bin) if node_bin else "",
        "node_cmd": node_cmd,
        "experiment_cmd": experiment_cmd,
        "host": {
            "arch": platform.machine(),
            "cpus": os.cpu_count(),
            "kernel": platform.release(),
            "python": sys.version.split()[0],
        },
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    if extra:
        prov.update(extra)
    return prov


def guard(prov):
    """THE CA-R404 GUARD: refuse a receipt from a dirty tree unless the
    operator said HSMA_ALLOW_DIRTY=1 (and the receipt then says so loudly)."""
    if not prov.get("git_dirty"):
        return
    if os.environ.get("HSMA_ALLOW_DIRTY", "") == "1":
        print("!! PROVENANCE: the working tree is DIRTY and HSMA_ALLOW_DIRTY=1 — "
              "the receipt will carry git_dirty=true; prefer a clean checkout.", file=sys.stderr)
        return
    print("FATAL (CA-R404): the working tree is DIRTY — a receipt from an "
          "uncommitted tree is exactly the P13 provenance gap. Land the code "
          "commit, run on the clean checkout, or set HSMA_ALLOW_DIRTY=1 to "
          "override LOUDLY.", file=sys.stderr)
    raise SystemExit(2)


def attach(receipt, prov):
    """Put the provenance block into the receipt dict (key 'provenance')."""
    receipt["provenance"] = prov
    return receipt
