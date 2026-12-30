#!/usr/bin/env python3
"""
HSMA :: verification_economics.py - P19: the worker/verifier model measured
against the REAL alternatives (the external audit's P19 ask: "Measure the
worker/verifier model against real alternatives, including GPU execution and
communication overhead" — answering its finding "Economic advantage over
recomputation — Unproven" with measurements, not with a claim).

What is measured, per size n (one claim per size per mode, deterministic
pseudo-random integer operands with entries in [-127, 127]):

  1. RECOMPUTE MODE   - a node booted with --demand-policy open receives
     (a, b), recomputes C = a x b in F_p, proves and verifies its own work;
     the node's INTERNAL timers are read from /verifier proof_metrics
     (gemm_ms, prove_ms, verify_ms — bound to the claim's work_id).
  2. EXTERNAL-PROOF MODE - a second node (--demand-policy open
     --verify-mode external-proof) receives (a, b, c, proof) from the
     INDEPENDENT worker binary (claim_worker) and verifies the proof without
     ever recomputing; the worker's gemm_us / prove_us and the node's
     verify_ms are recorded.
  3. THE HONEST ALTERNATIVE - plain recomputation of the SAME n*n*n product
     on THIS machine with numpy int64 (np.dot on int64 is exact in this band:
     |C_ij| <= n * 127^2 < 2^63), 5 repetitions, median; plus a naive
     pure-Python triple loop at n=65 (the cost of a verifier with no
     optimized integer kernel at all).
  4. COMMUNICATION - request bytes, response bytes, proof bytes, and the
     ratio (bytes on the wire) / (bytes of the result).
  5. DERIVED - verify_ms / recompute_ms, prove_ms / recompute_ms, a log-log
     fit of verify_ms(n) and recompute_ms(n) (the exponents) and the
     extrapolated crossover n* — labeled EXTRAPOLATION BEYOND THE MEASURED
     RANGE and compared with the claim band 64 < n <= 256.
  6. THE GPU ROW - a MODEL, never a measurement: no GPU exists on this host.
     GPU_verify_advantage(n) = recompute_gpu_ms(n) / verify_cpu_ms(n) with
     recompute_gpu_ms(n) = n^3 / (R_gpu * 1e9) * 1000 for placeholder
     throughputs R_gpu, plus the communication term wire_bytes / B.

Every node this experiment needs is booted INSIDE this process's lifetime
(subprocess.Popen, explicit PIDs, env HSMA_TESTNET_CPU_FOLD=1) and is
terminated before the receipt is written — nothing is left running.

Honest scope is in the receipt: one host, CPU only; the proof certifies an
UNTRUSTED worker's result — its value is trustless delegation, not compute
savings at these sizes; the GPU numbers are assumptions.

Run from examples/pouw_experiment/:
  python3 verification_economics.py --receipt receipts/receipt_verification_economics.json
  python3 verification_economics.py --extend-192   # adds n=192 only if the
                                                   # whole run stays under 25 min
"""
import argparse
import glob
import json
import math
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from hsma_inference_settlement_experiment import (  # noqa: E402
    Node, mat_to_hex, hex_to_mat, signed, poll_result)
import provenance  # noqa: E402  CA-R404: the receipt provenance law

EXPERIMENT = "hsma_p19_verification_economics"
BAND_LO, BAND_HI = -127, 127          # the integer band of the operands
SEED0 = 20261230                       # deterministic operands: seed = SEED0 + n
BASE_SIZES = (65, 96, 128)
OPTIONAL_SIZE = 192                    # admitted only inside the time budget
CLAIM_BAND = (64, 256)                 # the claim band: 64 < n <= 256
NUMPY_REPS = 5
NAIVE_REPS = 3
KEY_RE = re.compile(r"hsma_[0-9a-f]{20,}")
GPU_PLACEHOLDERS = (1e12, 1e13, 1e14)  # assumed MAC/s — NOT measured
LINK_BPS = {"1 Gbit/s": 1.25e8, "10 Gbit/s": 1.25e9}   # bytes per second


# ---------------------------------------------------------------- helpers
def median(v):
    v = sorted(v)
    m = len(v)
    if m == 0:
        return None
    return v[m // 2] if m % 2 else 0.5 * (v[m // 2 - 1] + v[m // 2])


def gen_pair(n):
    """deterministic pseudo-random integer operands in [-127, 127]; the SAME
    (a, b) is used for the baseline and for both node modes at this n."""
    rng = np.random.default_rng(SEED0 + n)
    a = rng.integers(BAND_LO, BAND_HI + 1, size=(n, n), dtype=np.int64)
    b = rng.integers(BAND_LO, BAND_HI + 1, size=(n, n), dtype=np.int64)
    return a, b


def naive_python_gemm(a, b):
    """the textbook triple loop: no numpy, no modular reduction (|C| < 2^63
    in this band), plain Python ints — the slowest honest recompute."""
    n = a.shape[0]
    al, bl = a.tolist(), b.tolist()
    c = [[0] * n for _ in range(n)]
    for i in range(n):
        for j in range(n):
            s = 0
            for k in range(n):
                s += al[i][k] * bl[k][j]
            c[i][j] = s
    return c


def mirror_count(c_hex, n, c_ref):
    """element-wise: the node's F_p result (signed representative) vs the
    exact int64 product; returns the number of matching elements."""
    m = hex_to_mat(c_hex, n)
    return sum(1 for i in range(n) for j in range(n)
               if signed(m[i][j]) == int(c_ref[i, j]))


def port_free(port):
    """no ACTIVE listener on this port? SO_REUSEADDR mirrors the node's own
    listeners (p2p::create_listener / run_explorer), so TIME_WAIT sockets left
    by a previous run do not count as busy."""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("0.0.0.0", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def detect_gpu():
    """soft detection: any GPU evidence on the host?"""
    ev = []
    if shutil.which("nvidia-smi"):
        ev.append("nvidia-smi on PATH")
    if os.path.isdir("/proc/driver/nvidia"):
        ev.append("/proc/driver/nvidia")
    if glob.glob("/dev/nvidia*"):
        ev.append("/dev/nvidia*")
    if glob.glob("/dev/dri/*"):
        ev.append("/dev/dri/*")
    return (len(ev) > 0), ev


def sha256_file(path):
    import hashlib
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 16), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def loadavg_1m():
    """the host's 1-minute load average at the moment of a measurement — the
    node's timers are single-shot, so a loaded shared host inflates them."""
    try:
        return round(os.getloadavg()[0], 2)
    except OSError:
        return None


def post_with_retry(node, path, body, what, max_wait=240):
    """the existing scripts' rate-limit pattern: 10 POSTs/min per key; on a
    429 wait 30 s and retry; GET routes are unlimited."""
    t0 = time.time()
    while True:
        st, rb = node.post_raw(path, body, timeout=300)
        if st != 429:
            return st, rb
        if time.time() - t0 > max_wait:
            raise SystemExit(f"FATAL: rate-limited too long on {what}")
        print(f"      rate-limited (429) on {what} — waiting 30s")
        time.sleep(30)


def raw_get_bytes(base, path, key):
    """the exact size of the server's /result body, measured not computed."""
    req = urllib.request.Request(base + path)
    if key:
        req.add_header("Authorization", "Bearer " + key)
    with urllib.request.urlopen(req, timeout=60) as r:
        return len(r.read())


def loglog_fit(ns, ts):
    """ln t = ln a + b ln n (least squares); t(n) = a * n^b."""
    if len(ns) < 2 or any((t is None) or t <= 0 for t in ts):
        return None
    xs = np.log(np.array(ns, dtype=float))
    ys = np.log(np.array(ts, dtype=float))
    b, ln_a = np.polyfit(xs, ys, 1)
    pred = b * xs + ln_a
    ss_res = float(((ys - pred) ** 2).sum())
    ss_tot = float(((ys - ys.mean()) ** 2).sum())
    steps = [round(float((ys[i + 1] - ys[i]) / (xs[i + 1] - xs[i])), 3) for i in range(len(ns) - 1)]
    return {"exponent": round(float(b), 4),
            "prefactor": round(float(math.exp(ln_a)), 8),
            "r2": round(1.0 - ss_res / ss_tot, 4) if ss_tot > 0 else 1.0,
            "points": len(ns), "sizes": list(ns),
            "values_ms": [round(float(t), 4) for t in ts],
            "step_slopes_between_consecutive_sizes": steps}


def crossover(fit_v, fit_r, label_v, label_r):
    """n* solving a_v n^bv = a_r n^br  =>  ln n* = (ln a_r - ln a_v)/(bv - br).
    No finite n* when the exponents tie; when bv >= br and verification is
    the slower side at the largest measured size, verification never becomes
    the cheaper side as n grows."""
    out = {"verifier_series": label_v, "alternative_series": label_r,
           "formula": "ln n* = (ln a_r - ln a_v) / (b_v - b_r)  with t(n) = a * n^b; "
                      "no finite n* when b_v >= b_r and verification is slower at the largest measured size",
           "label": "EXTRAPOLATION BEYOND THE MEASURED RANGE"}
    if fit_v is None or fit_r is None:
        out.update({"n_star": None, "status": "fit unavailable"})
        return out
    bv, br = fit_v["exponent"], fit_r["exponent"]
    av, ar = fit_v["prefactor"], fit_r["prefactor"]
    n_max = max(fit_v["sizes"])
    ratio_max = (av * n_max ** bv) / (ar * n_max ** br)
    out.update({"b_v": bv, "b_r": br, "ratio_at_largest_measured_n": round(ratio_max, 4)})
    if abs(bv - br) < 1e-9:
        if av < ar:
            out.update({"n_star": None, "status": "verification is cheaper at every n (equal exponents)"})
        elif av > ar:
            out.update({"n_star": None, "status": "NO CROSSOVER: verification stays more expensive than "
                                                 "recomputation at every n (equal exponents)"})
        else:
            out.update({"n_star": None, "status": "the two costs are equal at every n"})
        out["within_claim_band"] = False
        return out
    if bv > br and ratio_max >= 1.0:
        out.update({"n_star": None,
                    "status": "NO CROSSOVER: verification (n^%.2f) grows FASTER than recomputation (n^%.2f) "
                              "and is the slower side at the largest measured size" % (bv, br)})
        out["within_claim_band"] = False
        return out
    n_star = math.exp((math.log(ar) - math.log(av)) / (bv - br))
    n_min = min(fit_v["sizes"])
    if n_star < n_min:
        status = "below the measured range (verification already cheaper at every measured size)"
    elif n_star <= n_max:
        status = "inside the measured range"
    else:
        status = "beyond the measured range"
    out.update({"n_star": round(n_star, 1), "status": status,
                "within_claim_band": bool(CLAIM_BAND[0] < n_star <= CLAIM_BAND[1])})
    return out


# ---------------------------------------------------------------- a node the script owns
class OwnedNode:
    """one epoch_node process THIS script started (explicit PID) and stops."""

    def __init__(self, name, node_bin, port, flags, scratch):
        self.name, self.node_bin, self.port, self.flags = name, node_bin, port, flags
        self.xport = port + 1000
        self.dir = os.path.join(scratch, f"node_{name}")
        self.proc = None
        self.logf = None
        self.pid = None
        self.cmd_str = ""
        self.stopped_cleanly = False
        self._stop_announced = False

    def start(self):
        os.makedirs(self.dir, exist_ok=True)
        env = dict(os.environ)
        env["HSMA_TESTNET_CPU_FOLD"] = "1"
        cmd = [self.node_bin, str(self.port)] + list(self.flags)
        self.logf = open(os.path.join(self.dir, "node.log"), "w")
        self.proc = subprocess.Popen(cmd, cwd=self.dir, stdin=subprocess.DEVNULL,
                                     stdout=self.logf, stderr=subprocess.STDOUT, env=env)
        self.pid = self.proc.pid
        self.cmd_str = (f"cd {self.dir} && HSMA_TESTNET_CPU_FOLD=1 "
                        f"{self.node_bin} {self.port} {' '.join(self.flags)}  # explorer :{self.xport}")
        print(f"   node {self.name}: pid {self.pid} main:{self.port} explorer:{self.xport} "
              f"[{' '.join(self.flags)}]")
        # ready when the explorer's /api answers
        t0 = time.time()
        while time.time() - t0 < 120:
            if self.proc.poll() is not None:
                raise SystemExit(f"FATAL: node {self.name} died at boot (rc={self.proc.returncode}); "
                                 f"see {os.path.join(self.dir, 'node.log')}")
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{self.xport}/api", timeout=5) as r:
                    st = json.loads(r.read().decode())
                if "network" in st:
                    return st
            except Exception:
                pass
            time.sleep(1)
        raise SystemExit(f"FATAL: node {self.name}'s API never came up on :{self.xport}")

    def stop(self):
        """SIGTERM the PID this script started; SIGKILL only if it lingers."""
        if self.proc is None:
            return
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=10)
        self.stopped_cleanly = self.proc.poll() is not None
        if self.logf:
            self.logf.close()
        if not self._stop_announced:
            self._stop_announced = True
            print(f"   node {self.name} (pid {self.pid}) stopped: exited={self.stopped_cleanly} "
                  f"rc={self.proc.returncode}")

    def log_lines(self, needles, limit=40):
        out = []
        try:
            with open(os.path.join(self.dir, "node.log"), "r", errors="replace") as f:
                for line in f:
                    if any(nd in line for nd in needles):
                        out.append(line.rstrip()[:300])
                        if len(out) >= limit:
                            break
        except OSError:
            pass
        return out


# ---------------------------------------------------------------- per-claim runners
def run_recompute_claim(node, n, a_hex, b_hex, c_ref, encode_s):
    body = json.dumps({"n": n, "a": a_hex, "b": b_hex}, separators=(",", ":"))
    req_bytes = len(body.encode())
    t0 = time.perf_counter()
    st, rb = post_with_retry(node, "/submit_gemm", body, f"recompute n={n}")
    rtt_s = time.perf_counter() - t0
    if st != 200:
        raise SystemExit(f"FATAL: recompute submit n={n} -> HTTP {st}: {rb[:200]}")
    wid = json.loads(rb).get("work_id")
    res, latency = poll_result(node, wid, timeout_s=900)
    verified = res.get("verified") is True and res.get("status") == "DONE"
    resp_bytes = raw_get_bytes(node.base, f"/result/{wid}", node.key)
    pm = node.get("/verifier").get("proof_metrics", {})
    bound = (pm.get("work_id") == wid and pm.get("n") == n)
    mirror = mirror_count(res["result"], n, c_ref) if verified else 0
    return {"work_id": wid, "verified": verified, "proof_metrics_bound": bound,
            "gemm_ms": pm.get("gemm_ms"), "prove_ms": pm.get("prove_ms"),
            "verify_ms": pm.get("verify_ms"), "loadavg_1m": loadavg_1m(),
            "proof_struct_bytes": pm.get("proof_struct_bytes"),
            "proof_wire_bytes_node": pm.get("proof_wire_bytes"),
            "proof_rounds": pm.get("proof_rounds"),
            "request_bytes": req_bytes, "response_bytes": resp_bytes,
            "submit_rtt_s": round(rtt_s, 4), "verify_latency_s": round(latency, 3),
            "encode_s": round(encode_s, 4), "result_mirror": f"{mirror}/{n * n}",
            "result_mirror_ok": mirror == n * n}


def run_external_claim(node, worker_bin, n, a_hex, b_hex, c_ref, encode_s, scratch):
    fa = os.path.join(scratch, f"n{n}_a.hex")
    fb = os.path.join(scratch, f"n{n}_b.hex")
    fo = os.path.join(scratch, f"n{n}_claim.json")
    with open(fa, "w") as f:
        f.write(a_hex)
    with open(fb, "w") as f:
        f.write(b_hex)
    t0 = time.perf_counter()
    wcmd = [worker_bin, str(n), fa, fb, fo]
    if LAW != "sponge":
        wcmd += ["--challenge-law", LAW]
    wr = subprocess.run(wcmd, capture_output=True,
                        text=True, timeout=900)
    wall_s = time.perf_counter() - t0
    if wr.returncode != 0:
        raise SystemExit(f"FATAL: worker failed at n={n} rc={wr.returncode}: {wr.stderr[:300]}")
    with open(fo) as f:
        wj = json.load(f)
    for p in (fa, fb, fo):
        try:
            os.remove(p)
        except OSError:
            pass
    body = json.dumps({"n": n, "a": a_hex, "b": b_hex, "c": wj["c"], "proof": wj["proof"]},
                      separators=(",", ":"))
    req_bytes = len(body.encode())
    t0 = time.perf_counter()
    st, rb = post_with_retry(node, "/submit_gemm", body, f"external-proof n={n}")
    rtt_s = time.perf_counter() - t0
    if st != 200:
        raise SystemExit(f"FATAL: external submit n={n} -> HTTP {st}: {rb[:200]}")
    wid = json.loads(rb).get("work_id")
    res, latency = poll_result(node, wid, timeout_s=900)
    verified = res.get("verified") is True and res.get("status") == "DONE"
    resp_bytes = raw_get_bytes(node.base, f"/result/{wid}", node.key)
    pm = node.get("/verifier").get("proof_metrics", {})
    bound = (pm.get("work_id") == wid and pm.get("n") == n)
    node_mirror = mirror_count(res["result"], n, c_ref) if verified else 0
    worker_mirror = mirror_count(wj["c"], n, c_ref)
    return {"work_id": wid, "verified": verified, "proof_metrics_bound": bound,
            "worker_pid": wj.get("worker_pid"), "worker_gemm_us": wj.get("gemm_us"),
            "worker_prove_us": wj.get("prove_us"), "worker_wall_s": round(wall_s, 3),
            "worker_stderr": wr.stderr.strip()[:200],
            "proof_wire_bytes_worker": wj.get("proof_wire_bytes"),
            "proof_wire_bytes_node": pm.get("proof_wire_bytes"),
            "proof_wire_agree": wj.get("proof_wire_bytes") == pm.get("proof_wire_bytes"),
            "proof_struct_bytes": pm.get("proof_struct_bytes"),
            "proof_rounds": pm.get("proof_rounds"),
            "node_gemm_ms": pm.get("gemm_ms"), "node_prove_ms": pm.get("prove_ms"),
            "node_verify_ms": pm.get("verify_ms"), "loadavg_1m": loadavg_1m(),
            "request_bytes": req_bytes, "response_bytes": resp_bytes,
            "submit_rtt_s": round(rtt_s, 4), "verify_latency_s": round(latency, 3),
            "encode_s": round(encode_s, 4),
            "worker_c_mirror": f"{worker_mirror}/{n * n}", "worker_c_mirror_ok": worker_mirror == n * n,
            "result_mirror": f"{node_mirror}/{n * n}", "result_mirror_ok": node_mirror == n * n,
            "verifier_never_recomputed": (pm.get("gemm_ms") == 0 and pm.get("prove_ms") == 0)}


# ---------------------------------------------------------------- main
LAW = "sponge"   # set from --challenge-law in main()
EXPERIMENT = "hsma_p19_verification_economics"


def main():
    global LAW
    ap = argparse.ArgumentParser()
    ap.add_argument("--challenge-law", default="sponge", choices=["sponge", "sha2"],
                    help="P20 (DEF-446): sha2 = SHA-256 array commitments (opt-in); the worker gets the same law")
    ap.add_argument("--receipt", default="receipts/receipt_verification_economics.json")
    ap.add_argument("--node-bin", default=os.path.abspath(os.path.join(HERE, "..", "..", "build", "epoch_node")))
    ap.add_argument("--worker-bin", default=os.path.abspath(os.path.join(HERE, "..", "..", "build", "claim_worker")))
    ap.add_argument("--repo", default=os.path.abspath(os.path.join(HERE, "..", "..")))
    ap.add_argument("--build-type", default="MinSizeRel")
    ap.add_argument("--sizes", default=",".join(str(s) for s in BASE_SIZES))
    ap.add_argument("--extend-192", action="store_true",
                    help=f"add n={OPTIONAL_SIZE} ONLY if the projected whole run stays inside --budget-min")
    ap.add_argument("--budget-min", type=float, default=25.0)
    ap.add_argument("--port-base", type=int, default=32441,
                    help="P2P port of the recompute node (explorer = +1000); the external node uses +1")
    ap.add_argument("--keep-scratch", action="store_true")
    args = ap.parse_args()
    LAW = args.challenge_law
    global EXPERIMENT
    EXPERIMENT = "hsma_p19_verification_economics" if LAW == "sponge" else "hsma_p20_verification_economics_sha2"

    t_start = time.time()
    budget_s = args.budget_min * 60.0
    base_sizes = [int(s) for s in args.sizes.split(",") if s.strip()]
    if len(set(base_sizes)) != len(base_sizes):
        raise SystemExit("FATAL: --sizes carries a duplicate")
    # the optional size rides --extend-192 only; passed explicitly it is a base size
    optional_pending = args.extend_192 and OPTIONAL_SIZE not in base_sizes
    candidate_sizes = sorted(set(base_sizes) | ({OPTIONAL_SIZE} if optional_pending else set()))
    for n in candidate_sizes:
        if not (CLAIM_BAND[0] < n <= CLAIM_BAND[1]):
            raise SystemExit(f"FATAL: n={n} is outside the claim band 64 < n <= 256")

    def _on_term(signum, _frame):
        raise SystemExit(128 + signum)
    signal.signal(signal.SIGTERM, _on_term)
    signal.signal(signal.SIGHUP, _on_term)

    print("== [0/6] preflight ==")
    for label, path in (("epoch_node", args.node_bin), ("claim_worker", args.worker_bin)):
        if not (os.path.isfile(path) and os.access(path, os.X_OK)):
            raise SystemExit(f"FATAL: {label} binary not found or not executable at {path}")
        print(f"   {label}: {path} (sha256 {sha256_file(path)[:16]}...)")
    ports = [args.port_base, args.port_base + 1000, args.port_base + 1, args.port_base + 1001]
    busy = [p for p in ports if not port_free(p)]
    if busy:
        raise SystemExit(f"FATAL: port(s) {busy} already in use — pass another --port-base")
    gpu_present, gpu_ev = detect_gpu()
    load_start = loadavg_1m()
    print(f"   host: {os.cpu_count()} CPUs, numpy {np.__version__}, loadavg {load_start}; "
          f"GPU present: {gpu_present} {gpu_ev}")
    scratch = f"/tmp/hsma_p19_verification_economics_{os.getpid()}"
    os.makedirs(scratch, exist_ok=True)

    nodes = []
    rows = {}
    boot = {}
    optional_decision = {"optional_size": OPTIONAL_SIZE, "requested": args.extend_192, "admitted": False}
    node_log = {}
    try:
        # ------------------------------------------------------------ 1. baseline
        print("== [1/6] THE HONEST ALTERNATIVE: plain recomputation with numpy int64 "
              "(no node alive) ==")
        for n in candidate_sizes:
            a, b = gen_pair(n)
            bound = n * BAND_HI * BAND_HI
            reps = []
            c_np = None
            for _ in range(NUMPY_REPS):
                t0 = time.perf_counter()
                c_np = np.dot(a, b)
                reps.append((time.perf_counter() - t0) * 1000.0)
            med = median(reps)
            assert int(np.abs(c_np).max()) <= bound < 2 ** 63
            naive, naive_med, eq = None, None, None
            if n == 65:
                naive = []
                for _ in range(NAIVE_REPS):
                    t0 = time.perf_counter()
                    c_nv = naive_python_gemm(a, b)
                    naive.append((time.perf_counter() - t0) * 1000.0)
                naive_med = median(naive)
                eq = bool(np.array_equal(c_np, np.array(c_nv, dtype=np.int64)))
                print(f"   naive pure-Python triple loop: {naive_med:.1f} ms (median of {NAIVE_REPS}); "
                      f"numpy == naive: {eq}")
            rows[n] = {"n": n, "macs": n ** 3, "loadavg_1m": loadavg_1m(),
                       "baseline": {"numpy_int64_ms_reps": [round(x, 4) for x in reps],
                                    "numpy_int64_ms_median": round(med, 4),
                                    "numpy_gmac_per_s": round(n ** 3 / (med * 1e-3) / 1e9, 3),
                                    "overflow_bound_abs_c_le": bound,
                                    "naive_python_ms_reps": ([round(x, 2) for x in naive] if naive else None),
                                    "naive_python_ms_median": (round(naive_med, 2) if naive_med else None),
                                    "numpy_equals_naive": eq}}
            print(f"   n={n}: np.dot int64 median {med:.3f} ms over {NUMPY_REPS} reps "
                  f"({n ** 3:,} MACs; |C| <= {bound})")

        # ------------------------------------------------------------ 2. recompute mode
        print("== [2/6] RECOMPUTE MODE: one node, --demand-policy open ==")
        na = OwnedNode("A_recompute", args.node_bin, args.port_base, ["--demand-policy", "open", "--challenge-law", LAW], scratch)
        nodes.append(na)
        st_a = na.start()
        boot["A_recompute"] = {"pid": na.pid, "p2p_port": na.port, "explorer_port": na.xport,
                               "cmd": na.cmd_str, "flags": " ".join(na.flags),
                               "api": {k: st_a.get(k) for k in ("network", "epoch", "demand_policy",
                                                                 "shape_law", "verify_mode")}}
        print(f"   /api: demand_policy={st_a.get('demand_policy')} verify_mode={st_a.get('verify_mode')}")
        node_a = Node(f"http://127.0.0.1:{na.xport}")
        node_a.api_key()
        rec_wall = {}
        run_sizes = list(base_sizes)
        for n in base_sizes + ([OPTIONAL_SIZE] if optional_pending else []):
            if n == OPTIONAL_SIZE and optional_pending:
                # admit the optional size only if the projected WHOLE run stays in budget:
                # the largest base size's wall time, scaled by the cubic growth of the
                # n^3 work, for both node phases, with a 3x safety factor
                n_max = max(base_sizes)
                est_extra = 2 * 3.0 * rec_wall[n_max] * (OPTIONAL_SIZE / n_max) ** 3
                elapsed = time.time() - t_start
                admitted = (elapsed + est_extra) <= budget_s
                optional_decision = {"optional_size": OPTIONAL_SIZE, "requested": True,
                                     "elapsed_at_decision_s": round(elapsed, 1),
                                     "projected_extra_s": round(est_extra, 1),
                                     "budget_s": budget_s, "admitted": admitted}
                print(f"   optional n={OPTIONAL_SIZE}: projected extra {est_extra:.0f}s + "
                      f"{elapsed:.0f}s elapsed vs {budget_s:.0f}s budget -> "
                      f"{'ADMITTED' if admitted else 'SKIPPED (time budget)'}")
                if not admitted:
                    break
                run_sizes.append(n)
            a, b = gen_pair(n)
            c_ref = np.dot(a, b)
            t0 = time.perf_counter()
            a_hex, b_hex = mat_to_hex(a.tolist()), mat_to_hex(b.tolist())
            encode_s = time.perf_counter() - t0
            t0 = time.time()
            r = run_recompute_claim(node_a, n, a_hex, b_hex, c_ref, encode_s)
            rec_wall[n] = time.time() - t0
            rows.setdefault(n, {"n": n, "macs": n ** 3})["recompute_mode"] = r
            print(f"   n={n}: work {r['work_id']} verified={r['verified']} | gemm {r['gemm_ms']} ms "
                  f"prove {r['prove_ms']} ms verify {r['verify_ms']} ms | mirror {r['result_mirror']} "
                  f"| req {r['request_bytes']:,} B resp {r['response_bytes']:,} B")
        node_log["A_recompute"] = na.log_lines(
            ["[proof] work_id", "settled", "listening on port", "verify", "demand"])
        na.stop()
        boot["A_recompute"]["stopped"] = na.stopped_cleanly

        # ------------------------------------------------------------ 3. external-proof mode
        print("== [3/6] EXTERNAL-PROOF MODE: a second node, --verify-mode external-proof, "
              "fed by the independent worker ==")
        nb = OwnedNode("B_external", args.node_bin, args.port_base + 1,
                       ["--demand-policy", "open", "--verify-mode", "external-proof", "--challenge-law", LAW], scratch)
        nodes.append(nb)
        st_b = nb.start()
        boot["B_external"] = {"pid": nb.pid, "p2p_port": nb.port, "explorer_port": nb.xport,
                              "cmd": nb.cmd_str, "flags": " ".join(nb.flags),
                              "api": {k: st_b.get(k) for k in ("network", "epoch", "demand_policy",
                                                                "shape_law", "verify_mode")}}
        if st_b.get("verify_mode") != "external-proof":
            raise SystemExit("FATAL: node B did not boot in external-proof mode")
        print(f"   /api: demand_policy={st_b.get('demand_policy')} verify_mode={st_b.get('verify_mode')}")
        node_b = Node(f"http://127.0.0.1:{nb.xport}")
        node_b.api_key()
        for n in run_sizes:
            if time.time() - t_start > budget_s:
                raise SystemExit(f"FATAL: the run exceeded the {args.budget_min:.0f}-minute budget at n={n}")
            a, b = gen_pair(n)
            c_ref = np.dot(a, b)
            t0 = time.perf_counter()
            a_hex, b_hex = mat_to_hex(a.tolist()), mat_to_hex(b.tolist())
            encode_s = time.perf_counter() - t0
            e = run_external_claim(node_b, args.worker_bin, n, a_hex, b_hex, c_ref, encode_s, scratch)
            rows[n]["external_mode"] = e
            print(f"   n={n}: worker pid {e['worker_pid']} gemm {e['worker_gemm_us']} us prove "
                  f"{e['worker_prove_us']} us wire {e['proof_wire_bytes_worker']} B | node verify "
                  f"{e['node_verify_ms']} ms (gemm {e['node_gemm_ms']}, prove {e['node_prove_ms']} BY DESIGN) "
                  f"| verified={e['verified']} mirror {e['result_mirror']} | req {e['request_bytes']:,} B")
        node_log["B_external"] = nb.log_lines(
            ["[proof] work_id", "settled", "listening on port", "verify", "demand"])
        nb.stop()
        boot["B_external"]["stopped"] = nb.stopped_cleanly
    finally:
        for nd in nodes:
            nd.stop()
        if not args.keep_scratch:
            shutil.rmtree(scratch, ignore_errors=True)

    measured = [n for n in run_sizes if "recompute_mode" in rows.get(n, {}) and "external_mode" in rows.get(n, {})]
    elapsed_s = time.time() - t_start
    if optional_pending and not optional_decision.get("elapsed_at_decision_s"):
        optional_decision.update({"status": "not reached (the base sizes did not complete)"})
    print(f"   measured sizes: {measured} (whole run {elapsed_s:.0f}s, budget {budget_s:.0f}s)")

    # ------------------------------------------------------------ 4. communication
    print("== [4/6] communication overhead per claim ==")
    comm = {}
    for n in measured:
        r, e, base = rows[n]["recompute_mode"], rows[n]["external_mode"], rows[n]["baseline"]
        res_raw = n * n * 32
        proof = e["proof_wire_bytes_worker"] or 0
        comm[str(n)] = {
            "result_raw_bytes": res_raw, "result_hex_bytes": 2 * res_raw,
            "recompute_mode": {"request_bytes": r["request_bytes"], "response_bytes": r["response_bytes"],
                               "request_plus_response_bytes": r["request_bytes"] + r["response_bytes"],
                               "wire_over_result_raw": round((r["request_bytes"] + r["response_bytes"]) / res_raw, 3),
                               "proof_bytes_on_wire": r["proof_wire_bytes_node"],
                               "proof_note": "verified in-process, never serialized on the recompute path "
                                             f"(in-memory struct {r['proof_struct_bytes']} B)"},
            "external_mode": {"request_bytes": e["request_bytes"], "response_bytes": e["response_bytes"],
                              "request_plus_response_bytes": e["request_bytes"] + e["response_bytes"],
                              "wire_over_result_raw": round((e["request_bytes"] + e["response_bytes"]) / res_raw, 3),
                              "proof_wire_bytes": proof, "proof_hex_bytes": 2 * proof,
                              "proof_share_of_request": round(2 * proof / e["request_bytes"], 5),
                              "c_hex_bytes": 2 * res_raw,
                              "extra_request_bytes_over_recompute_mode": e["request_bytes"] - r["request_bytes"],
                              "submit_rtt_s": e["submit_rtt_s"]},
        }
        print(f"   n={n}: recompute req {r['request_bytes']:,} B / resp {r['response_bytes']:,} B | "
              f"external req {e['request_bytes']:,} B / resp {e['response_bytes']:,} B | proof {proof:,} B "
              f"| wire/result {comm[str(n)]['external_mode']['wire_over_result_raw']}x")

    # ------------------------------------------------------------ 5. derived
    print("== [5/6] derived numbers ==")
    table = []
    for n in measured:
        r, e, base = rows[n]["recompute_mode"], rows[n]["external_mode"], rows[n]["baseline"]
        rec = base["numpy_int64_ms_median"]
        naive = base["naive_python_ms_median"]
        table.append({
            "n": n, "macs": n ** 3,
            "gemm_ms": r["gemm_ms"], "prove_ms": r["prove_ms"], "verify_ms": r["verify_ms"],
            "recompute_ms": rec,
            "verify_over_recompute": round(r["verify_ms"] / rec, 2),
            "prove_over_recompute": round(r["prove_ms"] / rec, 2),
            "node_gemm_over_recompute": round(r["gemm_ms"] / rec, 2),
            "verifier_total_over_recompute": round((r["gemm_ms"] + r["prove_ms"] + r["verify_ms"]) / rec, 2),
            "external_verify_ms": e["node_verify_ms"],
            "external_verify_over_recompute": round(e["node_verify_ms"] / rec, 2),
            "worker_gemm_ms": round(e["worker_gemm_us"] / 1000.0, 3),
            "worker_prove_ms": round(e["worker_prove_us"] / 1000.0, 3),
            "worker_prove_over_recompute": round(e["worker_prove_us"] / 1000.0 / rec, 2),
            "naive_python_ms": naive,
            "verify_over_naive_python": (round(r["verify_ms"] / naive, 2) if naive else None),
            "proof_wire_bytes": e["proof_wire_bytes_worker"],
            "request_bytes_recompute": r["request_bytes"], "request_bytes_external": e["request_bytes"],
            "response_bytes": r["response_bytes"],
        })
    fits = {}
    for key, getter in (("verify_ms_recompute_mode", lambda t: t["verify_ms"]),
                        ("verify_ms_external_mode", lambda t: t["external_verify_ms"]),
                        ("prove_ms_recompute_mode", lambda t: t["prove_ms"]),
                        ("node_gemm_ms_Fp_recompute", lambda t: t["gemm_ms"]),
                        ("recompute_ms_numpy_int64", lambda t: t["recompute_ms"])):
        fits[key] = loglog_fit(measured, [getter(t) for t in table])
        f = fits[key]
        print(f"   fit {key}: t(n) = {f['prefactor']} * n^{f['exponent']} (r2 {f['r2']}, {f['points']} pts)"
              if f else f"   fit {key}: unavailable")
    cross = {
        "verify_vs_numpy_recompute": crossover(fits["verify_ms_recompute_mode"],
                                               fits["recompute_ms_numpy_int64"],
                                               "verify_ms (recompute mode)", "recompute_ms (numpy int64)"),
        "external_verify_vs_numpy_recompute": crossover(fits["verify_ms_external_mode"],
                                                        fits["recompute_ms_numpy_int64"],
                                                        "verify_ms (external-proof mode)", "recompute_ms (numpy int64)"),
        "verify_vs_node_Fp_gemm": crossover(fits["verify_ms_recompute_mode"],
                                            fits["node_gemm_ms_Fp_recompute"],
                                            "verify_ms (recompute mode)", "gemm_ms (the node's own F_p recompute)"),
    }
    for k, v in cross.items():
        print(f"   crossover {k}: n* = {v.get('n_star')} -> {v['status']} "
              f"(within 64 < n <= 256: {v.get('within_claim_band')})")
    ratios = [t["verify_over_recompute"] for t in table]
    primary = cross["verify_vs_numpy_recompute"]
    fp_cross = cross["verify_vs_node_Fp_gemm"]
    fp_txt = (f"; even against the node's own F_p recompute — the slowest alternative measured and the most "
              f"favorable to verification — the crossover is n* = {fp_cross.get('n_star')} "
              f"({'inside' if fp_cross.get('within_claim_band') else 'outside'} the band)"
              if fp_cross.get("n_star") else "")
    if primary.get("n_star") is None or not primary.get("within_claim_band"):
        plain = (f"No crossover inside the claim band (64 < n <= 256): at every measured size verifying the "
                 f"proof cost {min(ratios):.0f}x to {max(ratios):.0f}x more than plainly recomputing the "
                 f"same product, and the fitted power laws put the crossover at "
                 f"n* = {primary.get('n_star')} "
                 f"({'an extrapolation far beyond the band, not a measurement' if primary.get('n_star') else 'no finite n* — verification never becomes the cheaper side'})"
                 f"{fp_txt}.")
    else:
        plain = (f"The fitted power laws put the crossover INSIDE the claim band at n* = "
                 f"{primary.get('n_star')} — an extrapolation, to be confirmed by measurement at that size.")
    print(f"   {plain}")
    no_in_band = not any(v.get("within_claim_band") for v in cross.values())

    # ------------------------------------------------------------ 6. the GPU row (a MODEL)
    print(f"== [6/6] the GPU row: a MODEL with placeholders "
          f"({'no GPU on this host' if not gpu_present else 'the GPU on this host is NOT used'}) ==")
    gpu_rows = []
    for n in measured:
        t = next(x for x in table if x["n"] == n)
        wire_proof = comm[str(n)]["external_mode"]["request_plus_response_bytes"]
        wire_rec = comm[str(n)]["recompute_mode"]["request_plus_response_bytes"]
        for r_gpu in GPU_PLACEHOLDERS:
            # UNIT LAW: R_gpu is the assumed throughput in MAC/s, so the n^3 MACs
            # of one product take n^3 / R_gpu seconds. (The same equation written
            # with R_gpu in GMAC/s is n^3 / (R_gpu_G * 1e9) * 1000 ms,
            # R_gpu_G = R_gpu / 1e9.)
            rec_gpu_ms = n ** 3 / r_gpu * 1000.0
            row = {"n": n,
                   "R_gpu_mac_per_s": r_gpu,
                   "R_gpu_gmac_per_s": r_gpu / 1e9,
                   "R_gpu_source": "assumed throughput, NOT measured",
                   "recompute_gpu_ms": rec_gpu_ms,
                   "recompute_gpu_us": rec_gpu_ms * 1000.0,
                   "verify_cpu_ms": t["verify_ms"],
                   "GPU_verify_advantage": rec_gpu_ms / t["verify_ms"],
                   "measured": False}
            row["comm"] = {}
            row["GPU_verify_advantage_incl_comm"] = {}
            for link, b_bytes in LINK_BPS.items():
                cp = wire_proof / b_bytes * 1000.0        # ms on the wire, proof path
                cr = wire_rec / b_bytes * 1000.0          # ms on the wire, recompute path
                row["comm"][link] = {"B_bytes_per_s": b_bytes,
                                     "proof_path_wire_bytes": wire_proof, "proof_path_comm_ms": cp,
                                     "recompute_path_wire_bytes": wire_rec, "recompute_path_comm_ms": cr}
                row["GPU_verify_advantage_incl_comm"][link] = {
                    "proof_path": (rec_gpu_ms + cp) / t["verify_ms"],
                    "recompute_path": (rec_gpu_ms + cr) / t["verify_ms"]}
            gpu_rows.append(row)
    worst_1g = max(r["GPU_verify_advantage_incl_comm"]["1 Gbit/s"]["recompute_path"] for r in gpu_rows)
    if worst_1g < 1.0:
        reading = (f"under every assumed throughput the GPU recomputes the product in microseconds while the "
                   f"CPU verifier spends the measured verify_ms; even adding the communication term at "
                   f"1 Gbit/s, the worst case (recompute + wire, recompute path) is {worst_1g * 100:.1f}% of "
                   f"verify_ms — recomputing on the GPU stays cheaper than verifying on the CPU at every "
                   f"measured size. These are ASSUMPTIONS, not measurements.")
    else:
        reading = (f"under the assumed throughputs the GPU recompute is negligible but the communication "
                   f"term at 1 Gbit/s reaches {worst_1g:.2f}x verify_ms at the largest size — the link, "
                   f"not the multiply, would decide. These are ASSUMPTIONS, not measurements.")
    gpu_note = ("no GPU was available on the host; every GPU number below follows from an ASSUMED "
                "throughput the reader supplies" if not gpu_present else
                "a GPU is present on this host but this experiment executes NOTHING on it; every GPU "
                "number below follows from an ASSUMED throughput the reader supplies")
    gpu_model = {
        "label": f"MODEL — NOT A MEASUREMENT ({gpu_note})",
        "gpu_available_on_host": gpu_present,
        "gpu_detection_evidence": gpu_ev,
        "measured": False,
        "formula": {
            "GPU_verify_advantage(n)": "recompute_gpu_ms(n) / verify_cpu_ms(n)   "
                                       "[> 1: verifying on the CPU is cheaper than recomputing on the GPU; "
                                       "< 1: recomputing on the GPU is cheaper than verifying on the CPU]",
            "recompute_gpu_ms(n)": "n^3 / R_gpu * 1000   [R_gpu in MAC/s: the n^3 MACs of one product divided "
                                   "by the assumed throughput, in ms; the same equation with R_gpu in GMAC/s "
                                   "reads n^3 / (R_gpu_G * 1e9) * 1000, R_gpu_G = R_gpu / 1e9]",
            "comm_ms(n, B)": "wire_bytes(n) / B * 1000   [B in bytes/s; "
                            "1 Gbit/s = 1.25e8 B/s, 10 Gbit/s = 1.25e9 B/s]",
            "wire_bytes(n)": "MEASURED bytes on the wire per claim, two paths: the proof path (the "
                            "external-proof request a, b, c, proof + the /result response) and the "
                            "recompute path (the recompute-mode request a, b + the /result response); "
                            "hex-encoded, so the operands dominate in both",
            "verify_cpu_ms(n)": "the MEASURED recompute-mode verify_ms(n) — the only measured input to "
                                "this model besides the wire sizes",
            "GPU_verify_advantage_incl_comm": "(recompute_gpu_ms + comm_ms) / verify_cpu_ms",
        },
        "placeholders_R_gpu_mac_per_s": list(GPU_PLACEHOLDERS),
        "rows": gpu_rows,
        "reading": reading,
    }
    for row in gpu_rows:
        if row["R_gpu_mac_per_s"] == 1e12:
            c1 = row["comm"]["1 Gbit/s"]
            print(f"   n={row['n']} R_gpu=1e12 MAC/s (assumed, NOT measured): recompute_gpu "
                  f"{row['recompute_gpu_us']:.3f} us vs verify_cpu {row['verify_cpu_ms']} ms -> "
                  f"advantage {row['GPU_verify_advantage']:.2e}; comm @1 Gbit/s proof path "
                  f"{c1['proof_path_comm_ms']:.2f} ms / recompute path {c1['recompute_path_comm_ms']:.2f} ms")

    # ------------------------------------------------------------ gates + receipt
    print("== gates ==")
    g1 = (len(measured) > 0
          and all(rows[n]["recompute_mode"]["verified"] and rows[n]["external_mode"]["verified"]
                  and rows[n]["recompute_mode"]["proof_metrics_bound"]
                  and rows[n]["external_mode"]["proof_metrics_bound"]
                  and rows[n]["recompute_mode"]["result_mirror_ok"]
                  and rows[n]["external_mode"]["result_mirror_ok"]
                  and rows[n]["external_mode"]["worker_c_mirror_ok"] for n in measured))
    g2 = (all(rows[n]["baseline"]["numpy_int64_ms_median"] > 0
              and len(rows[n]["baseline"]["numpy_int64_ms_reps"]) == NUMPY_REPS for n in measured)
          and (65 not in measured or (rows[65]["baseline"]["naive_python_ms_median"] is not None
                                      and rows[65]["baseline"]["numpy_equals_naive"] is True)))
    g3 = (all(t["verify_over_recompute"] is not None and t["prove_over_recompute"] is not None
              and t["external_verify_over_recompute"] is not None for t in table)
          and all(fits[k] is not None for k in ("verify_ms_recompute_mode", "recompute_ms_numpy_int64"))
          and all(cross[k].get("status") for k in cross))
    g4 = (gpu_model["label"].startswith("MODEL — NOT A MEASUREMENT")
          and all(r["measured"] is False and "NOT measured" in r["R_gpu_source"] for r in gpu_rows)
          and gpu_model["measured"] is False and len(gpu_rows) == len(measured) * len(GPU_PLACEHOLDERS))
    g5 = all(rows[n]["external_mode"]["verifier_never_recomputed"]
             and (rows[n]["external_mode"]["worker_pid"] or 0) > 0
             and rows[n]["external_mode"]["proof_wire_agree"] for n in measured)
    g6 = all(nd.stopped_cleanly for nd in nodes) and len(nodes) == 2
    gates = [
        (f"G1 every measured size produced a node-verified claim in BOTH modes, the proof_metrics "
         f"bound to each claim's work_id, and the settled result equal to the exact int64 product "
         f"({', '.join(str(n) for n in measured)})", g1),
        ("G2 the plain recomputation baseline was measured (numpy int64, 5 repetitions, median, at "
         "every measured size; the naive pure-Python triple loop at n=65 agreeing with numpy)", g2),
        ("G3 the derived ratios, the log-log exponents and the crossover extrapolation are present "
         "with their formulas", g3),
        (f"G4 the GPU row is a labeled MODEL ({'no GPU on the host' if not gpu_present else 'the GPU on this host was not used'}; "
         "every example labeled 'assumed throughput, NOT measured'; nothing in it is a measured claim)", g4),
        ("G5 the external-proof verifier never recomputed (gemm_ms = 0 and prove_ms = 0 BY DESIGN on "
         "every external claim) and the worker ran as a separate process", g5),
        ("G6 every node process this script started was terminated and reaped before the receipt", g6),
    ]
    ok = all(v for _, v in gates)

    vr = [t["verify_over_recompute"] for t in table]
    er = [t["external_verify_over_recompute"] for t in table]
    gr = [t["node_gemm_over_recompute"] for t in table]
    nv = next((t for t in table if t["naive_python_ms"]), None)
    naive_line = (f"a NAIVE pure-Python triple loop recomputes n={nv['n']} in {nv['naive_python_ms']:.1f} ms "
                  f"— {nv['verify_over_naive_python']:.1f}x FASTER than verifying the proof "
                  f"({nv['verify_ms']} ms): even a verifier with no optimized integer kernel at all "
                  f"recomputes faster than it verifies" if nv else "")
    numpy_fit = fits["recompute_ms_numpy_int64"]
    honest_scope = {
        "what_the_numbers_show": [
            f"ONE host ({os.cpu_count()} CPUs, CPU-only build, HSMA_TESTNET_CPU_FOLD=1 testnet receipt "
            f"band), sizes n in {measured}: verifying the sum-check proof cost {min(vr):.0f}x to "
            f"{max(vr):.0f}x more than plainly recomputing the same product with numpy int64 "
            f"(recompute mode; external-proof mode {min(er):.0f}x to {max(er):.0f}x), and the node's own "
            f"F_p recompute is itself {min(gr):.0f}x to {max(gr):.0f}x the plain int64 product",
            f"the verifier's cost grows as about n^{fits['verify_ms_recompute_mode']['exponent']} (three "
            f"Pedersen vector commitments over n^2 elements, the O(n^2) witness fold and the 7-8 round "
            f"sum-check) while the multiply grows as about n^{numpy_fit['exponent']} "
            f"(numpy) / n^{fits['node_gemm_ms_Fp_recompute']['exponent']} (F_p): the verifier's penalty "
            f"shrinks with n but is still {vr[-1]:.0f}x at n={measured[-1]}",
            f"the numpy exponent ({numpy_fit['exponent']}) sits above the cubic ideal because of cache "
            f"effects on this host (consecutive-size slopes {numpy_fit['step_slopes_between_consecutive_sizes']}); "
            f"the node's F_p gemm shows the clean n^{fits['node_gemm_ms_Fp_recompute']['exponent']}",
            naive_line,
            f"the proof is small — {table[0]['proof_wire_bytes']} B at n={measured[0]} "
            f"({table[-1]['proof_wire_bytes']} B at n={measured[-1]}) — while the operands (a, b) dominate "
            f"the wire in BOTH modes: the external-proof request carries the result c and the proof on top "
            f"of the same operands the recompute node already receives",
            f"the EXTRAPOLATED crossover between verification and plain recomputation is "
            f"n* = {primary.get('n_star')} ({primary['status']}), "
            f"{'inside' if primary.get('within_claim_band') else 'outside'} the claim band 64 < n <= 256; "
            f"the most favorable crossover for verification (against the node's own F_p recompute) is "
            f"n* = {fp_cross.get('n_star')}, "
            f"{'inside' if fp_cross.get('within_claim_band') else 'outside'} the band",
            plain,
        ],
        "what_the_numbers_do_not_show": [
            f"GPU EXECUTION: {'no GPU exists on this host' if not gpu_present else 'the GPU on this host was not used'}; "
            "the GPU row is a MODEL built on placeholder throughputs and an assumed link — never a measurement",
            "TWO PHYSICAL MACHINES: the worker and the verifier are separate processes on ONE host; "
            "communication is loopback byte counting (plus the measured submit round trip), not a "
            "wide-area network with real latency",
            (f"ANY ECONOMIC ADVANTAGE OF VERIFICATION OVER RECOMPUTATION AT THESE SIZES: none was found "
             f"(no crossover inside the claim band). " if no_in_band else
             "a crossover inside the claim band is only EXTRAPOLATED here, not measured. ")
            + "The proof certifies an UNTRUSTED worker's result — its value is TRUSTLESS DELEGATION (the "
              "verifier settles a result it did not compute and does not trust, without recomputing), "
              "not compute savings at n <= 256",
            "that the baseline is F_p arithmetic: it is a plain int64 product, exact in this band "
            "because |C_ij| <= n*127^2 < 2^63, so the signed representative of the F_p result equals the "
            "int64 product (checked element by element on every claim)",
            "statistical confidence on the node side: ONE claim per size per mode (the node's and the "
            "worker's timers are single-shot); only the numpy baseline is a 5-repetition median. The "
            "1-minute host load at each measurement is recorded (loadavg_1m): this is a shared "
            f"{os.cpu_count()}-CPU host, and concurrent work inflates the single-shot timers — the "
            "exponents and the extrapolated crossover move between runs, the verdict does not",
            f"that the exponents or the crossover are measured: they rest on {len(measured)} sizes and "
            "extend a fitted power law beyond the measured range",
            "anything about trained-model accuracy or inference quality (the operands are pseudo-random "
            "integers in [-127, 127])",
        ],
        "scope": "ONE host, TWO node processes booted and stopped by this script (one at a time), open "
                 "policy; ONE independent worker process per size",
        "api_key": "REDACTED (policy: never stored or logged)",
    }

    prov = provenance.collect(repo=args.repo, node_bin=args.node_bin,
                              build_type=args.build_type,
                              node_cmd=" || ".join(boot[k]["cmd"] for k in ("A_recompute", "B_external") if k in boot),
                              experiment_cmd=" ".join(sys.argv),
                              extra={"worker_binary": args.worker_bin,
                                     "worker_binary_sha256": sha256_file(args.worker_bin),
                                     "node_env": {"HSMA_TESTNET_CPU_FOLD": "1"},
                                     "numpy": np.__version__})
    prov["node_binary_sha256"] = sha256_file(args.node_bin)
    provenance.guard(prov)

    receipt = {
        "experiment": EXPERIMENT,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "software_commit": prov["git_commit"],
        "milestone": "P19 (the external audit: 'Economic advantage over recomputation — Unproven'; "
                     "'Measure the worker/verifier model against real alternatives, including GPU "
                     "execution and communication overhead'): the worker/verifier model measured "
                     "against plain recomputation on this host, with the GPU row as a labeled model",
        "setup": {
            "operand_band": f"entries uniform in [{BAND_LO}, {BAND_HI}], numpy default_rng({SEED0} + n); "
                            "the SAME (a, b) per n for the baseline and both node modes",
            "sizes_requested": base_sizes,
            "sizes_measured": measured,
            "optional_size_decision": optional_decision,
            "budget_min": args.budget_min, "elapsed_s": round(elapsed_s, 1),
            "budget_respected": elapsed_s <= budget_s,
            "measurement_order": "1) numpy baseline with no node alive; 2) recompute-mode node (booted, "
                                 "measured, stopped); 3) external-proof node (booted, measured, stopped) "
                                 "fed by one claim_worker process per size",
            "nodes": boot,
            "worker_binary": args.worker_bin,
            "host": {"cpus": os.cpu_count(), "numpy": np.__version__,
                     "gpu_present": gpu_present, "gpu_detection_evidence": gpu_ev,
                     "loadavg_1m_at_start": load_start},
        },
        "measured_table": [rows[n] for n in measured],
        "table": table,
        "communication": comm,
        "derived": {
            "formulas": {
                "verify_over_recompute": "verify_ms(n) / recompute_ms(n)   [the verifier's penalty: "
                                         "proof verification vs plainly recomputing the same product]",
                "prove_over_recompute": "prove_ms(n) / recompute_ms(n)",
                "node_gemm_over_recompute": "gemm_ms(n) / recompute_ms(n)   [the node's F_p recompute "
                                            "vs the numpy int64 product]",
                "verifier_total_over_recompute": "(gemm_ms + prove_ms + verify_ms) / recompute_ms(n)   "
                                                 "[the recompute-mode node does all three itself]",
                "loglog_fit": "ln t(n) = ln a + b ln n, least squares over the measured sizes; "
                              "t(n) = a * n^b; the exponent is b",
                "crossover": "n* solves a_v n^b_v = a_r n^b_r  =>  ln n* = (ln a_r - ln a_v) / (b_v - b_r); "
                             "no finite n* when b_v >= b_r and verification is the slower side at the "
                             "largest measured size",
            },
            "per_size": table,
            "loglog_fits": fits,
            "crossover": cross,
            "crossover_plain_sentence": plain,
            "claim_band": {"lo_exclusive": CLAIM_BAND[0], "hi_inclusive": CLAIM_BAND[1]},
        },
        "gpu_model": gpu_model,
        "node_log_lines": node_log,
        "gates": [{"gate": g[0], "pass": g[1]} for g in gates],
        "verdict": ((f"MEASURED AGAINST THE REAL ALTERNATIVE: on this CPU-only host, verifying the "
                     f"sum-check proof cost {min(vr):.0f}x to {max(vr):.0f}x more than plainly recomputing "
                     f"the product at every measured size ({', '.join(str(n) for n in measured)}); no "
                     f"crossover exists inside the claim band 64 < n <= 256 (the most favorable "
                     f"extrapolated crossover is n* = {fp_cross.get('n_star')}, against the node's own F_p "
                     f"recompute — an extrapolation, not a measurement); the GPU row is a labeled model, "
                     f"not a measurement.")
                    if (ok and no_in_band) else
                    (f"MEASURED AGAINST THE REAL ALTERNATIVE: a crossover inside the claim band is "
                     f"indicated by the fitted power laws (n* = {primary.get('n_star')}) — an "
                     f"EXTRAPOLATION, not a measurement; the GPU row is a labeled model, not a measurement."
                     if ok else
                     "VERDICT: FAIL/PARTIAL — the failing gates above ARE the honest gaps")),
        "honest_scope": honest_scope,
        "provenance": prov,
    }
    out = json.dumps(receipt, indent=1)
    if KEY_RE.search(out):
        raise SystemExit("FATAL: receipt contains an API-key pattern — refusing to write")
    rdir = os.path.dirname(os.path.abspath(args.receipt))
    os.makedirs(rdir, exist_ok=True)
    with open(args.receipt, "w") as f:
        f.write(out)
    print(f"   receipt -> {args.receipt} ({len(out)} bytes, key-pattern scanned)")
    print("== the measured table ==")
    hdr = (f"{'n':>4} {'gemm_ms':>9} {'prove_ms':>9} {'verify_ms':>9} {'recompute_ms':>12} "
           f"{'verify/rec':>10} {'prove/rec':>9} {'ext.verify':>10} {'proof_B':>8} {'req_B':>10}")
    print(hdr)
    for t in table:
        print(f"{t['n']:>4} {t['gemm_ms']:>9} {t['prove_ms']:>9} {t['verify_ms']:>9} "
              f"{t['recompute_ms']:>12} {t['verify_over_recompute']:>10} {t['prove_over_recompute']:>9} "
              f"{t['external_verify_ms']:>10} {t['proof_wire_bytes']:>8} {t['request_bytes_external']:>10}")
    print("== verdict ==")
    for name, v in gates:
        print(f"   [{'PASS' if v else 'FAIL'}] {name}")
    print(f"   {receipt['verdict']}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
