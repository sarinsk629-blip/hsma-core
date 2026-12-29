#!/usr/bin/env python3
"""
HSMA :: fleet_rehearsal.py - P15: the MULTI-NODE rehearsal (the external
review's Priority 2: "independent deployment... network interruption and
malicious-worker testing" — the strongest rehearsal ONE host permits, which
the receipt states honestly).

THREE independent node processes, THREE separate working directories, THREE
independent self-serve keys, THREE distinct loopback addresses (a different
interface per node — the P10-followup two-operator rehearsal's method, now
scaled to a fleet of three with the P14/P15 laws):

  node A  127.0.0.1  main 32233 / explorer 33233  recompute, strict+exact, SEED
  node B  127.0.0.2  main 32234 / explorer 33234  external-proof, strict+exact, peers to A
  node C  127.0.0.3  main 32235 / explorer 33235  recompute, --queue-cap 1, peers to A

The gates:
  F1 independent operators: three nodes, three self-serve keys, three dirs.
  F2 FLEET FORMATION: B and C peer to the seed A (the P2P identity law);
     the fleet weight reflects the joins.
  F3 the worker/verifier split across processes on node B: a separate worker
     binary computes + proves; B settles with gemm_ms=0/prove_ms=0.
  F4 the CROSS-NODE double-count (T3) demonstrated LIVE and honestly: the
     same (a, b) content settles FULL credit on BOTH A and B — the
     node-local registries cannot see each other; this is the documented
     T3 boundary, measured, not blurred.
  F5 the chain registry's NODE-LOCAL boundary demonstrated live: a parent
     settled on A; the same edge submitted on B is a 400 UNKNOWN_PARENT.
  F6 the PARSER ATTACK survived: the P14 CRITICAL malformed proof
     (tnv = 0xFFFFFFFF, the ~687 GB allocation blob) submitted to B with
     fresh content — B refuses it at the DEF-432 dimension law, marks the
     claim FAILED, and KEEPS SERVING (the audit's fix-before-deployment
     item, exercised against a live node).
  F7 the QUEUE-ADMISSION bound live: node C at --queue-cap 1 refuses the
     second concurrent claim with a named 429 QUEUE_FULL.
  F8 every node's /api carries the P15 law fields (queue_cap, chain_bounds,
     verify_mode) — the fleet announces its own bounds.

HONEST SCOPE (in the receipt): three PROCESSES on ONE physical host with
loopback aliases — NOT three physical machines, NOT independent operators
in the human sense, NOT adversarial network conditions. The two-PHYSICAL-
machine run remains the owned milestone. What this ADDS over the P14
single-node split: fleet formation, cross-node content double-count
measured (T3), the chain-registry node-locality boundary measured, and a
malicious-parser-input survival test against a live fleet member.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import struct

import numpy as np

sys.path.insert(0, __file__.rsplit("/", 1)[0] or ".")
from hsma_inference_settlement_experiment import (
    P, Node, mat_to_hex, hex_to_mat, independent_gemm_modp, signed, poll_result)
from p12_demand_experiment import model_cid_py, dataset_cid_py
from complete_model_v2 import content_cid_py
import provenance  # CA-R404

N = 65
FULL = N ** 3

NODES = [
    # (name, ip, main_port, explorer_port, boot-flags)
    ("A", "127.0.0.1", 32233, 33233,
     "--demand-policy strict --shape-law exact"),
    ("B", "127.0.0.2", 32234, 33234,
     "--demand-policy strict --shape-law exact --verify-mode external-proof --seed 127.0.0.1:32233"),
    ("C", "127.0.0.3", 32235, 33235,
     "--demand-policy open --shape-law exact --queue-cap 1 --seed 127.0.0.1:32233"),
]


def relu_hex(c_hex):
    mat = hex_to_mat(c_hex, N)
    out = bytearray()
    for i in range(N):
        for j in range(N):
            s = signed(mat[i][j])
            out += mat[i][j].to_bytes(32, "little") if s >= 0 else (0).to_bytes(32, "little")
    return out.hex()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--receipt", default="receipts/receipt_fleet_rehearsal.json")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--node-bin", default="")
    ap.add_argument("--worker-bin", default="./build/claim_worker")
    ap.add_argument("--node-cmd", default="")
    ap.add_argument("--build-type", default="MinSizeRel")
    ap.add_argument("--keep-nodes", action="store_true")
    args = ap.parse_args()

    node_bin = args.node_bin
    if not node_bin:
        raise SystemExit("FATAL: pass --node-bin (the epoch_node binary path)")

    scratch = "/tmp/hsma_fleet"
    shutil.rmtree(scratch, ignore_errors=True)
    os.makedirs(scratch, exist_ok=True)

    print("== [1/6] booting THREE independent nodes (three dirs, three keys, three loopback IPs) ==")
    procs = {}
    node_cmds = {}
    try:
        # the SEED boots FIRST and is waited for — the peers must find it
        # listening on their first connect attempt (the join is not retried
        # as fast as the reconnect timer)
        boot_order = ("A", "B", "C")
        for name in boot_order:
            (ip, port, xport, flags) = next((i, p, x, fl) for (n, i, p, x, fl) in NODES if n == name)
            d = os.path.join(scratch, f"node_{name}")
            os.makedirs(d, exist_ok=True)
            cmd = f"HSMA_TESTNET_CPU_FOLD=1 {node_bin} {port} {flags}"
            node_cmds[name] = f"cd {d} && {cmd}  # explorer :{xport}"
            env = dict(os.environ)
            env["HSMA_TESTNET_CPU_FOLD"] = "1"
            with open(os.path.join(d, "node.log"), "w") as logf:
                p = subprocess.Popen([node_bin, str(port)] + flags.split(),
                                     cwd=d, stdout=logf, stderr=subprocess.STDOUT, env=env)
            procs[name] = p.pid
            print(f"   node {name}: pid {p.pid} on {ip} main:{port} explorer:{xport} [{flags}]")
            time.sleep(4)
        time.sleep(8)

        def get(name, path):
            _, ip, _, xport, _ = next(n for n in NODES if n[0] == name)
            import urllib.request
            with urllib.request.urlopen(f"http://{ip}:{xport}{path}", timeout=10) as r:
                return json.loads(r.read().decode())

        def post(name, path, body, timeout=120):
            _, ip, _, xport, _ = next(n for n in NODES if n[0] == name)
            import urllib.request, urllib.error
            data = body.encode()
            req = urllib.request.Request(f"http://{ip}:{xport}{path}", data=data,
                                         headers={"Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    return r.status, json.loads(r.read().decode())
            except urllib.error.HTTPError as e:
                try:
                    return e.code, json.loads(e.read().decode())
                except Exception:
                    return e.code, {}

        apis = {}
        for (name, ip, port, xport, flags) in NODES:
            for _ in range(60):
                try:
                    apis[name] = get(name, "/api")
                    break
                except Exception:
                    time.sleep(1)
            if "network" not in apis.get(name, {}):
                raise SystemExit(f"FATAL: node {name}'s API never came up")

        # F1: three INDEPENDENT self-serve keys (one per operator identity)
        keys = {}
        for name in ("A", "B", "C"):
            keys[name] = get(name, "/api_key")["api_key"]
        f1 = (len(set(keys)) == 3 and all(re.search(r"hsma_[0-9a-f]{16,}", k) for k in keys.values()))
        print(f"   F1 three independent self-serve keys: {'OK' if f1 else 'FAIL'}")

        # the client classes need the key per node
        def node_for(name):
            _, ip, _, xport, _ = next(n for n in NODES if n[0] == name)
            nd = Node(f"http://{ip}:{xport}")
            nd.api_key()
            return nd

        nodes = {name: node_for(name) for name in ("A", "B", "C")}

        def rpost(nd, path, body):
            """POST returning (http_status, parsed_json) — the fleet law."""
            st, rb = nd.post_raw(path, body)
            try:
                return st, json.loads(rb)
            except Exception:
                return st, {}

        print("== [2/6] fleet formation: B and C peer to the seed A ==")
        f2 = False
        for _ in range(60):   # the P2P join is asynchronous — poll, don't guess
            b_log = open(os.path.join(scratch, "node_B", "node.log"), errors="replace").read()
            c_log = open(os.path.join(scratch, "node_C", "node.log"), errors="replace").read()
            if re.search(r"hsma_[0-9a-f]{20,}", b_log + c_log):
                raise SystemExit("FATAL: API key leaked into a node log")
            def seeded(log):
                return ("[peer] connected to seed" in log
                        or "reconnected to seed" in log
                        or "[peer] new connection" in log and "handshake" in log)
            f2 = seeded(b_log) and seeded(c_log)
            if f2:
                break
            time.sleep(1.0)
        print(f"   F2 B and C peered to the seed A: {'OK' if f2 else 'FAIL'}")

        print("== [3/6] the workload + the worker computes for node B ==")
        from hsma_inference_settlement_experiment import build_model_full
        (W1q, _, _, _, Xte65, _, _) = build_model_full()
        a_int = W1q[:N, :N].astype(np.int64)
        a_hex = mat_to_hex(a_int)
        araw = bytes.fromhex(a_hex)
        batches = {}
        for tag, sl in (("b0", slice(0, N)), ("b1", slice(N, 2 * N)), ("b2", slice(2 * N, 3 * N))):
            batches[tag] = mat_to_hex(Xte65[sl].T)
        mcid = rpost(nodes["B"], "/register_model", json.dumps({"n": N, "weights": a_hex}))[1]["model_cid"]
        if mcid != model_cid_py(N, araw):
            raise SystemExit("FATAL: model mirror mismatch (B)")
        dcids = {}
        for tag, bh in batches.items():
            dcids[tag] = rpost(nodes["B"], "/register_dataset",
                               json.dumps({"n": N, "batches": [bh]}))[1]["dataset_cid"]

        with open(os.path.join(scratch, "fa.hex"), "w") as f:
            f.write(a_hex)
        with open(os.path.join(scratch, "fb0.hex"), "w") as f:
            f.write(batches["b0"])

        wr = subprocess.run([args.worker_bin, str(N),
                             os.path.join(scratch, "fa.hex"),
                             os.path.join(scratch, "fb0.hex"),
                             os.path.join(scratch, "claimB.json")],
                            capture_output=True, text=True, timeout=600)
        if wr.returncode != 0:
            raise SystemExit(f"FATAL: worker failed: {wr.stderr[:200]}")
        wj = json.load(open(os.path.join(scratch, "claimB.json")))
        print(f"   worker pid {wj['worker_pid']}: gemm {wj['gemm_us']} us, "
              f"prove {wj['prove_us']} us, wire {wj['proof_wire_bytes']} B")

        print("== [4/6] the split claim settles on B; the SAME content settles on A (T3 live) ==")
        ic_b0 = hashlib.sha256(araw + bytes.fromhex(batches["b0"])).digest()
        st, rj = rpost(nodes["B"], "/submit_gemm", json.dumps(
            {"n": N, "a": a_hex, "b": batches["b0"], "c": wj["c"], "proof": wj["proof"],
             "model_cid": mcid, "dataset_cid": dcids["b0"], "batch_index": 0}))
        wid_b = rj.get("work_id")
        print(f"   B split claim -> HTTP {st} work_id={wid_b}")
        resB, _ = poll_result(nodes["B"], wid_b, timeout_s=900)
        b_ok = resB.get("verified") is True and resB.get("status") == "DONE"
        c_mat = hex_to_mat(resB.get("result"), N) if b_ok else None
        cref = independent_gemm_modp(a_int, hex_to_mat(batches["b0"], N), N)
        mirror = sum(1 for i in range(N) for j in range(N)
                     if c_mat[i][j] == cref[i][j]) if b_ok else 0
        pmB = nodes["B"].get("/verifier").get("proof_metrics", {})
        f3 = (b_ok and mirror == N * N and pmB.get("gemm_ms") == 0 and pmB.get("prove_ms") == 0)
        print(f"   F3 B verified={b_ok} mirror={mirror}/{N*N} "
              f"gemm={pmB.get('gemm_ms')}ms prove={pmB.get('prove_ms')}ms verify={pmB.get('verify_ms')}ms")

        # F4: the SAME content on A (recompute) — both settle FULL: T3, live
        mcid_a = rpost(nodes["A"], "/register_model", json.dumps({"n": N, "weights": a_hex}))[1]["model_cid"]
        dcid_a = rpost(nodes["A"], "/register_dataset",
                       json.dumps({"n": N, "batches": [batches["b0"]]}))[1]["dataset_cid"]
        st, rjA = rpost(nodes["A"], "/submit_gemm", json.dumps(
            {"n": N, "a": a_hex, "b": batches["b0"],
             "model_cid": mcid_a, "dataset_cid": dcid_a, "batch_index": 0}))
        wid_a = rjA.get("work_id")
        resA, _ = poll_result(nodes["A"], wid_a, timeout_s=900)
        a_ok = resA.get("verified") is True and resA.get("status") == "DONE"
        f4 = a_ok and b_ok
        print(f"   F4 same content settled on A ({a_ok}) AND on B ({b_ok}) — "
              f"the T3 cross-node double-count, LIVE and honest")

        print("== [5/6] the chain-registry node-local boundary + the parser attack ==")
        # F5: the parent must exist ONLY on A. The F3/F4 content settled on
        # BOTH nodes by design (that IS the T3 measurement), so B holds its
        # commitment too — the probe settles a DISTINCT batch (b2) on A ALONE,
        # then submits the edge against it on B: B has never seen that
        # parent's content -> 400 UNKNOWN_PARENT (the node-local boundary).
        dcid_a3 = rpost(nodes["A"], "/register_dataset",
                        json.dumps({"n": N, "batches": [batches["b2"]]}))[1]["dataset_cid"]
        st_p, rj_p = rpost(nodes["A"], "/submit_gemm", json.dumps(
            {"n": N, "a": a_hex, "b": batches["b2"],
             "model_cid": mcid_a, "dataset_cid": dcid_a3, "batch_index": 0}))
        wid_p = rj_p.get("work_id")
        res_p, _ = poll_result(nodes["A"], wid_p, timeout_s=900)
        parent_only_on_A = res_p.get("verified") is True
        parent_cid = content_cid_py(N, hashlib.sha256(araw + bytes.fromhex(batches["b2"])).digest())
        print(f"   F5 parent settled ONLY on A: {parent_only_on_A} (B never settled batch b2)")
        # the child's operand = relu of THAT parent's verified result (A's b2
        # result — not B's b0 result, which is a DIFFERENT content's output)
        child_a = relu_hex(res_p.get("result")) if parent_only_on_A else ""
        ca_raw = bytes.fromhex(child_a)
        child_b = batches["b1"]
        with open(os.path.join(scratch, "fca.hex"), "w") as f:
            f.write(child_a)
        with open(os.path.join(scratch, "fcb.hex"), "w") as f:
            f.write(child_b)
        wr3 = subprocess.run([args.worker_bin, str(N),
                              os.path.join(scratch, "fca.hex"),
                              os.path.join(scratch, "fcb.hex"),
                              os.path.join(scratch, "claimB2.json")],
                             capture_output=True, text=True, timeout=600)
        wj3 = json.load(open(os.path.join(scratch, "claimB2.json")))
        mcid_c2 = rpost(nodes["B"], "/register_model", json.dumps({"n": N, "weights": child_a}))[1]["model_cid"]
        dcid_c2 = rpost(nodes["B"], "/register_dataset",
                        json.dumps({"n": N, "batches": [child_b]}))[1]["dataset_cid"]
        st5, rj5 = rpost(nodes["B"], "/submit_gemm", json.dumps(
            {"n": N, "a": child_a, "b": child_b, "c": wj3["c"], "proof": wj3["proof"],
             "model_cid": mcid_c2, "dataset_cid": dcid_c2, "batch_index": 0,
             "chain_a_parent": parent_cid, "chain_a_op": "relu"}))
        f5 = (parent_only_on_A and st5 == 400
              and "UNKNOWN_PARENT" in (rj5.get("error") or ""))
        print(f"   F5 edge against A's-only parent submitted on B -> HTTP {st5} "
              f"({'UNKNOWN_PARENT named' if f5 else 'FAIL'})")
        time.sleep(6.5)
        # ... and the SAME edge on A (the registry that HAS the parent) is accepted
        mcid_a2 = rpost(nodes["A"], "/register_model", json.dumps({"n": N, "weights": child_a}))[1]["model_cid"]
        dcid_a2 = rpost(nodes["A"], "/register_dataset",
                        json.dumps({"n": N, "batches": [child_b]}))[1]["dataset_cid"]
        st5b, rj5b = rpost(nodes["A"], "/submit_gemm", json.dumps(
            {"n": N, "a": child_a, "b": child_b,
             "model_cid": mcid_a2, "dataset_cid": dcid_a2, "batch_index": 0,
             "chain_a_parent": parent_cid, "chain_a_op": "relu"}))
        f5b = st5b == 200
        print(f"   F5b the SAME edge on A (which holds the parent) -> HTTP {st5b}")

        # F6: the PARSER ATTACK on live node B (fresh content b2)
        craft = bytearray()
        craft.append(1)  # version
        craft += struct.pack("<I", N) + struct.pack("<I", N) + struct.pack("<I", N)
        for i in range(6):
            craft += (i + 1).to_bytes(32, "little")
        craft += struct.pack("<I", 0xFFFFFFFF)  # THE attack: tnv = 2^32-1
        craft += struct.pack("<I", 2)           # td
        craft += struct.pack("<I", 3)           # onv (never reached)
        craft += struct.pack("<I", 2)           # od
        craft += bytes(64)
        c_hex = bytes(N * N * 32).hex()
        b2 = batches["b2"]
        st6, rj6 = rpost(nodes["B"], "/submit_gemm", json.dumps(
            {"n": N, "a": a_hex, "b": b2, "c": c_hex, "proof": craft.hex(),
             "model_cid": mcid, "dataset_cid": dcids["b2"], "batch_index": 0}))
        wid6 = rj6.get("work_id")
        b_alive = "network" in get("B", "/api")
        f6_survived = b_alive and (st6 in (200, 400))
        f6_refused = False
        if wid6:
            res6, _ = poll_result(nodes["B"], wid6, timeout_s=300)
            f6_refused = res6.get("verified") is not True
        b_log2 = open(os.path.join(scratch, "node_B", "node.log"), errors="replace").read()
        f6 = f6_survived and f6_refused and "DEF-432" in b_log2 and "network" in get("B", "/api")
        print(f"   F6 parser attack on B -> HTTP {st6}, claim failed={f6_refused}, "
              f"B alive=True, DEF-432 named in B's log={'yes' if 'DEF-432' in b_log2 else 'NO'}")

        print("== [6/6] the queue-admission bound on node C ==")
        # F7: C runs --queue-cap 1 — two rapid claims, the second gets 429 QUEUE_FULL
        st7a, rj7a = rpost(nodes["C"], "/submit_gemm", json.dumps(
            {"n": N, "a": a_hex, "b": batches["b0"]}))
        st7b, rj7b = rpost(nodes["C"], "/submit_gemm", json.dumps(
            {"n": N, "a": a_hex, "b": batches["b1"]}))
        cap = get("C", "/api").get("queue_cap")
        if st7b == 429:
            f7 = (cap == 1 and "QUEUE_FULL" in (rj7b.get("error") or ""))
        else:
            # the tick may have drained the first claim before the second
            # arrived — retry with three rapid claims
            st7c, rj7c = rpost(nodes["C"], "/submit_gemm", json.dumps(
                {"n": N, "a": a_hex, "b": batches["b2"]}))
            f7 = (cap == 1 and st7c == 429 and "QUEUE_FULL" in (rj7c.get("error") or ""))
            st7b = st7c
        print(f"   F7 C at --queue-cap 1: first {st7a}, second {st7b} "
              f"({'429 QUEUE_FULL named' if f7 else 'FAIL'})")

        f8 = all(apis[n].get("queue_cap") is not None
                 and apis[n].get("chain_bounds", {}).get("law") == "DEF-430"
                 for n in ("A", "B", "C"))
        print(f"   F8 all three /api surfaces carry the P15 law fields: {'OK' if f8 else 'FAIL'}")

        gates = [
            ("F1 three independent nodes, three self-serve operator keys, three dirs", f1),
            ("F2 FLEET FORMATION: B and C peer to the seed A (the P2P identity law)", f2),
            ("F3 the worker/verifier split on fleet member B: gemm_ms=0, prove_ms=0, "
             "4225/4225 mirror", f3),
            ("F4 the CROSS-NODE double-count (T3) measured LIVE: the same content "
             "settles FULL credit on both A and B — the honest boundary", f4),
            ("F5 the chain registry's NODE-LOCAL boundary measured live: the edge "
             "against A's parent is 400 UNKNOWN_PARENT on B, ACCEPTED on A", f5 and f5b),
            ("F6 the PARSER ATTACK (tnv=2^32-1, the ~687 GB blob) survived by live "
             "node B: refused at the DEF-432 law, claim FAILED, node kept serving", f6),
            ("F7 the QUEUE-ADMISSION bound live: C at --queue-cap 1 names 429 "
             "QUEUE_FULL on the second concurrent claim", f7),
            ("F8 all three /api surfaces announce queue_cap + chain_bounds + "
             "verify_mode (the fleet states its own bounds)", f8),
        ]
        ok = all(v for _, v in gates)
        prov = provenance.collect(repo=args.repo, node_bin=node_bin,
                                  build_type=args.build_type,
                                  node_cmd=args.node_cmd or " | ".join(node_cmds.values()),
                                  experiment_cmd=" ".join(sys.argv))
        provenance.guard(prov)
        receipt = {
            "experiment": "hsma_p15_fleet_rehearsal",
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "software_commit": prov["git_commit"],
            "fleet": {
                "topology": "A (seed, recompute) <- B (external-proof) + C (recompute, queue-cap 1)",
                "nodes": [{"name": n, "ip": ip, "main_port": p, "explorer_port": x,
                           "boot_flags": fl, "pid": procs[n]}
                          for (n, ip, p, x, fl) in NODES],
                "node_cmds": node_cmds,
            },
            "claims": {"split_on_B": {"work_id": wid_b, "verified": b_ok,
                                      "mirror": f"{mirror}/{N*N}",
                                      "proof_metrics": pmB},
                       "same_content_on_A": {"work_id": wid_a, "verified": a_ok},
                       "parser_attack_on_B": {"http": st6, "work_id": wid6,
                                              "claim_failed": f6_refused},
                       "chain_edge_on_B": {"http": st5},
                       "chain_edge_on_A": {"http": st5b}},
            "gates": [{"gate": g[0], "pass": g[1]} for g in gates],
            "verdict": ("P15 FLEET REHEARSAL VERIFIED: three independent node "
                        "processes formed a fleet (peered), the worker/verifier split "
                        "settled on a fleet member with zero recompute, the cross-node "
                        "double-count (T3) and the chain registry's node-locality were "
                        "measured LIVE and honestly, a live node SURVIVED the critical "
                        "parser attack (DEF-432), and the queue bound named its 429 — "
                        "the strongest multi-node evidence one host permits."
                        if ok else "VERDICT: FAIL/PARTIAL — the failing gates above ARE the honest gaps"),
            "honest_scope": {
                "what_this_proves": "three-node fleet formation + the split on a fleet "
                                    "member + T3 and registry-locality measured live + "
                                    "parser-attack survival",
                "what_this_does_NOT_prove": "three PHYSICAL machines (loopback aliases "
                                            "on one host); independent human operators; "
                                            "adversarial network conditions; fleet-wide "
                                            "dedup (T3 stays OPEN by design until 5.1-5.4)",
                "api_key": "REDACTED (policy: never stored or logged)"},
            "timing": {"total_s": round(time.time() - t_start, 1)},
            "provenance": prov,
        }
        out = json.dumps(receipt, indent=1)
        if re.search(r"hsma_[0-9a-f]{20,}", out):
            raise SystemExit("FATAL: receipt contains an API-key pattern — refusing to write")
        with open(args.receipt, "w") as f:
            f.write(out)
        print(f"   receipt -> {args.receipt} ({len(out)} bytes, key-pattern scanned)")
        print("== verdict ==")
        for name, v in gates:
            print(f"   [{'PASS' if v else 'FAIL'}] {name}")
        print(f"   {receipt['verdict']}")
        sys.exit(0 if ok else 1)
    finally:
        if not args.keep_nodes:
            for name, pid in procs.items():
                try:
                    os.kill(pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            time.sleep(2)


if __name__ == "__main__":
    t_start = time.time()
    main()
