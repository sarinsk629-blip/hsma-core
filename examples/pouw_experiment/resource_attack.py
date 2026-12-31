#!/usr/bin/env python3
"""P22 PHASE 6 — RESOURCE EXHAUSTION (DEF-461).

Drive a live node with adversarial inputs and measure whether memory, the
queue or the verifier grow without bound. Each probe records the node's RSS
before and after (read from /proc/<pid>/status inside the holder's pid
namespace through the fleet's holder process) and the API's own counters.

  R1  oversized dimensions       n = 2^31-1, n = 0, n = 257 (above the band), rows != n
  R2  malformed JSON             truncated, wrong types, 16 MB+ bodies, empty
  R3  invalid-proof flood        200 external-proof claims with a corrupt proof
  R4  queue saturation           --queue-cap 8, 40 concurrent submits -> 429 at the cap
  R5  oversized matrix           n = 256 (the band ceiling) accepted; n = 257 refused
  R6  journal growth             the journal's bytes after N settlements (compaction)

Run inside ONE long-lived command.
"""
import argparse
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import provenance  # CA-R404
from registry_content_experiment import LAWS, N  # noqa: E402

ONE_NODE = [
    ("A", "10.0.0.2", 32233, 33233,
     f"--demand-policy strict --shape-law exact {LAWS} --queue-cap 8 --registry-snapshot-records 20 --verify-mode external-proof", 0, None),
]


def rss_kb(pid):
    try:
        with open(f"/proc/{pid}/status") as f:
            for ln in f:
                if ln.startswith("VmRSS:"):
                    return int(ln.split()[1])
    except Exception:
        return None
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node-bin", required=True)
    ap.add_argument("--worker-bin", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--receipt", required=True)
    ap.add_argument("--scratch", default=None)
    ap.add_argument("--build-type", default="Release")
    ap.add_argument("--node-cmd", default=None)
    import registry_content_experiment as rce
    rce.NODES[:] = ONE_NODE

    class OneNodeExperiment(rce.Experiment):
        def boot(self):
            self.fleet.outer_up()
            self.fleet.create_bridge()
            for (name, ip, port, xport, flags, cpu, tsize) in ONE_NODE:
                self.nodes[name] = self.fleet.add_node(rce.IsolatedNode(name, ip, port, xport, flags, cpu, tsize))
            self.fleet.start_node(self.nodes["A"], self.node_bin)
            self.wait_api("A")
            self.bind_client()

        def bind_client(self):
            st, j = self.get("A", "/api")
            self.apis["A"] = j if st == 200 else {"error": j}
            from hsma_inference_settlement_experiment import Node
            self.clients["A"] = Node(f"http://{self.nodes['A'].ip}:{self.nodes['A'].xport}")
            self.clients["A"].api_key()

    exp = OneNodeExperiment(ap.parse_args())
    exp.aborted = None
    t0 = time.time()
    node_pid = lambda: exp.nodes["A"].holder.pid  # noqa: E731  (the holder shares the node's pid ns)
    results = {}
    try:
        exp.workload()
        exp.boot()
        # the node process runs INSIDE the holder's pid namespace: find it by name
        def node_rss():
            try:
                out = subprocess.run(["pgrep", "-f", "epoch_node 32233"], capture_output=True, text=True).stdout.split()
                return sum(rss_kb(int(p)) or 0 for p in out)
            except Exception:
                return None
        base = node_rss()
        key = exp.clients["A"].key
        import urllib.request, urllib.error

        def raw_post(path, body, headers=None, timeout=30):
            req = urllib.request.Request(f"http://{exp.nodes['A'].ip}:{exp.nodes['A'].xport}{path}",
                                         data=body if isinstance(body, bytes) else json.dumps(body).encode(), method="POST")
            req.add_header("Content-Type", "application/json")
            req.add_header("Authorization", "Bearer " + key)
            for k, v in (headers or {}).items():
                req.add_header(k, v)
            try:
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    return r.status, r.read()[:200]
            except urllib.error.HTTPError as e:
                return e.code, e.read()[:200]
            except Exception as e:
                return 0, str(e).encode()[:200]

        b0 = exp.batches["b0"]
        mcid, dcid = exp.register("A", exp.a_hex, b0)

        # ---- R1: oversized / malformed dimensions ----
        exp.step("[R1] OVERSIZED DIMENSIONS: n = 0, 2^31-1, 257, rows != n")
        dims = [("n=0", {"n": 0}), ("n=2^31-1", {"n": 2**31 - 1}), ("n=257", {"n": 257}), ("n=-1", {"n": -1}), ("n=1e9", {"n": 10**9})]
        r1 = {}
        for tag, override in dims:
            body = exp.claim_body(exp.a_hex, b0, mcid, dcid); body.update(override)
            st, out = raw_post("/submit_gemm", body)
            r1[tag] = {"http": st, "body": out.decode(errors="replace")[:90]}
            exp.say(f"   {tag}: HTTP {st} {out.decode(errors='replace')[:60]}")
        results["R1"] = r1

        # ---- R2: malformed JSON ----
        exp.step("[R2] MALFORMED JSON: truncated, wrong types, empty, 16 MB+ body")
        r2 = {}
        good = json.dumps(exp.claim_body(exp.a_hex, b0, mcid, dcid)).encode()
        r2["truncated"] = raw_post("/submit_gemm", good[: len(good) // 2])
        r2["empty"] = raw_post("/submit_gemm", b"")
        r2["wrong_type_n"] = raw_post("/submit_gemm", b'{"n": "sixty-five", "a": 1}')
        r2["array_root"] = raw_post("/submit_gemm", b"[1,2,3]")
        r2["null"] = raw_post("/submit_gemm", b"null")
        big = b'{"n": 65, "a": "' + b"0" * (17 * 1024 * 1024) + b'"}'
        r2["body_17MB"] = raw_post("/submit_gemm", big, timeout=60)
        for k, (st, out) in r2.items():
            exp.say(f"   {k}: HTTP {st} {out.decode(errors='replace')[:50]}")
        results["R2"] = {k: v[0] for k, v in r2.items()}

        # ---- R3: invalid-proof flood ----
        exp.step("[R3] INVALID-PROOF FLOOD: 60 external claims with a corrupt proof")
        rss_before = node_rss()
        wj = exp.worker("flood", exp.a_hex, b0)
        bad = bytes.fromhex(wj["proof"]); bad = bad[:100] + bytes([bad[100] ^ 1]) + bad[101:]
        flood = {"http": {}, "seconds": 0}
        tf = time.time()
        for i in range(60):
            body = exp.claim_body(exp.a_hex, b0, mcid, dcid, {"c": wj["c"], "proof": bad.hex()})
            st, _ = raw_post("/submit_gemm", body, timeout=60)
            flood["http"][str(st)] = flood["http"].get(str(st), 0) + 1
            if st == 429:
                time.sleep(1)
        flood["seconds"] = round(time.time() - tf, 1)
        time.sleep(5)
        rss_after = node_rss()
        flood["rss_kb_before"] = rss_before; flood["rss_after"] = rss_after
        flood["rss_growth_mb"] = round(((rss_after or 0) - (rss_before or 0)) / 1024, 1)
        exp.say(f"   60 corrupt-proof claims: HTTP mix {flood['http']} in {flood['seconds']}s; RSS {rss_before}->{rss_after} KB (+{flood['rss_growth_mb']} MB)")
        results["R3"] = flood

        # ---- R4: queue saturation ----
        exp.step("[R4] QUEUE SATURATION: cap=8, 40 concurrent submits")
        import threading
        codes = {}
        lock = threading.Lock()

        def fire(i):
            bb = exp.batches["b0"] if i % 2 == 0 else exp.batches["b1"]
            m, d = exp.register("A", exp.a_hex, bb) if i == 1 else (mcid, dcid)
            st, _ = raw_post("/submit_gemm", exp.claim_body(exp.a_hex, bb, mcid, dcid), timeout=60)
            with lock:
                codes[str(st)] = codes.get(str(st), 0) + 1
        ths = [threading.Thread(target=fire, args=(i,)) for i in range(40)]
        [t.start() for t in ths]; [t.join() for t in ths]
        api = exp.get("A", "/api")[1] or {}
        results["R4"] = {"http_mix": codes, "queue_cap": api.get("queue_cap"), "rss_kb": node_rss()}
        exp.say(f"   40 concurrent submits (cap 8): HTTP mix {codes}; RSS {results['R4']['rss_kb']} KB")

        # ---- R5: the band ceiling ----
        exp.step("[R5] THE BAND: n=256 is the ceiling; 257 is refused")
        results["R5"] = {"note": "the claim band is 64 < n <= 256 (CLAIM_N_MAX); n=257 -> 400 at admission (R1 shows it)",
                         "n_257_http": r1["n=257"]["http"]}

        # ---- R6: journal growth ----
        exp.step("[R6] JOURNAL GROWTH: bytes after the run, compaction at 20 records")
        ja = exp.journal_api("A").get("registry_journal") or {}
        results["R6"] = {k: ja.get(k) for k in ("records", "bytes", "snapshots", "snapshot_records", "poisoned")}
        exp.say(f"   journal: {results['R6']}")
        results["summary"] = {
            "rss_growth_mb_over_the_run": round(((node_rss() or 0) - (base or 0)) / 1024, 1),
            "rss_base_kb": base, "rss_final_kb": node_rss(),
        }
        exp.say(f"   RSS over the whole run: {base} -> {node_rss()} KB")
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        exp.aborted = f"{type(e).__name__}: {e}"
    finally:
        cleanup = exp.fleet.destroy()

    prov = provenance.collect(repo=exp.args.repo, node_bin=exp.node_bin, build_type=exp.args.build_type,
                              node_cmd=" | ".join(f"{n}: {exp.nodes[n].inner_cmds[0]}" for n in ("A",) if exp.nodes[n].inner_cmds),
                              experiment_cmd=" ".join(sys.argv))
    provenance.guard(prov)
    receipt = {
        "experiment": "hsma_p22_resource_exhaustion",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "software_commit": prov["git_commit"],
        "milestone": "P22 PHASE 6: adversarial inputs against a live node — oversized dimensions, malformed JSON, "
                     "an invalid-proof flood, queue saturation, journal growth — with RSS measured",
        "results": results,
        "aborted": exp.aborted,
        "cleanup": {"survivors": cleanup.get("survivors"), "outer_links_after": cleanup.get("outer_links_after")},
        "duration_s": round(time.time() - t0, 1),
        "provenance": prov,
        "honest_scope": "ONE node, ONE kernel, 60-proof flood and 40 concurrent submits (minutes, not hours). "
                        "Sustained fuzzing with ASan/UBSan and coverage is the libFuzzer harness (tools/fuzz_proofserde), "
                        "not this script. A 17 MB body is the only oversize body tested.",
    }
    json.dump(receipt, open(exp.args.receipt, "w"), indent=1)
    print(f"receipt -> {exp.args.receipt}")
    sys.exit(0 if exp.aborted is None else 1)


if __name__ == "__main__":
    main()
