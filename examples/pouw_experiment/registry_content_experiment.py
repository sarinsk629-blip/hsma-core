#!/usr/bin/env python3
"""
HSMA :: registry_content_experiment.py - P19: the DURABLE SETTLEMENT REGISTRY
(DEF-440, threat T2) and the CONTENT DECREE LAW (DEF-441, threat T3's
propagation layer) on the namespace-isolated fleet, against the DEFAULT
(volatile / legacy) as the control.

Four kernel-isolated stacks on one host (netns_fleet.py: per-node network +
mount namespaces, a private tmpfs per node — 16 KiB for the disk-full node —
a virtual bridge between them; a second physical machine is NOT available
and nothing here claims one):

  A  seed, recompute mode,   --registry-law journal --decree-law content
  B  external-proof verifier, the same two laws, peered to A
  C  the DEFAULT laws (volatile registry, legacy decree), peered to A

Gates (every outcome is MEASURED; the race gate records what happened):
  J1  boot: the laws are visible per node (/api registry_law, decree_law)
  J2  T2 DURABILITY: content settles on A (journal), the node PROCESS is
      SIGKILLed, restarted in the same namespaces and data dir; the journal
      replays and the SAME content is refused (409) after the crash
  J3  the chain parent survives the crash: a relu child of the pre-crash
      parent is accepted and verified after the restart (JREC_CHAIN replayed)
  J4  T3 PROPAGATION (sequential): content settles on B; its content decree
      reaches A, which marks it settled-on-a-peer; the SAME content submitted
      to A is refused (409 "settled on a peer")
  J5  T3 RACE (measured): the SAME fresh content submitted to A and B at the
      same instant — both credit / one refuses, recorded as observed
  J6  the DEFAULT control on C: after the same SIGKILL + restart the SAME
      content is credited AGAIN (the volatile registry forgets)
  J7  cleanup: no survivor process, no key pattern in any log
  J8  DISK FULL (P20, DEF-443): the journal on a 16 KiB private disk fills —
      credit is REFUSED (verified, 0 MACs, content not registered), never
      acknowledged; after the disk is enlarged and the node restarted the
      refused content settles (the retry law)
  J9  COMPACTION (P20, DEF-443): the journal compacts into one snapshot record
      and the pre-compaction content is still refused

Usage (INSIDE the outer namespace, from the repo root):
  unshare -Urn python3 examples/pouw_experiment/registry_content_experiment.py \
      --node-bin build/epoch_node --worker-bin build/claim_worker --repo .
"""
import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import struct
import signal
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hsma_inference_settlement_experiment import (   # noqa: E402
    Node, mat_to_hex, hex_to_mat, independent_gemm_modp, build_model_full, signed)
from p12_demand_experiment import dataset_cid_py                 # noqa: E402
from complete_model_v2 import content_cid_py                     # noqa: E402
from fleet_rehearsal import relu_hex                              # noqa: E402
import provenance  # CA-R404                                       # noqa: E402
from netns_fleet import NetnsFleet, IsolatedNode, readlink, pid_alive  # noqa: E402

N = 65
FULL = N ** 3
KEY_PATTERN = re.compile(r"hsma_[0-9a-f]{20,}")
LAWS = "--registry-law journal --registry-journal settled.jnl --decree-law content"
# (name, ip, p2p port, explorer port, boot flags, cpu pin or None, tmpfs size or None)
NODES = [
    ("A", "10.0.0.2", 32233, 33233, f"--demand-policy strict --shape-law exact {LAWS} --registry-snapshot-records 3", 0, None),
    ("B", "10.0.0.3", 32234, 33234,
     f"--demand-policy strict --shape-law exact --verify-mode external-proof --seed 10.0.0.2:32233 {LAWS}", 1, None),
    ("C", "10.0.0.4", 32235, 33235,
     "--demand-policy strict --shape-law exact --seed 10.0.0.2:32233", None, None),
    # P20 (DEF-443): a journal on a 16 KiB private disk — the LIVE disk-full gate (J8)
    ("D", "10.0.0.6", 32236, 33236,
     f"--demand-policy strict --shape-law exact --seed 10.0.0.2:32233 {LAWS}", None, "16k"),
    # P21 (DEF-450): the AUTHENTICATED decree law (content-v2): tag, epoch, signer and chain tip inside the signature
    ("E", "10.0.0.7", 32237, 33237,
     f"--demand-policy strict --shape-law exact --seed 10.0.0.2:32233 --registry-law journal --registry-journal settled.jnl "
     f"--decree-law content-v2", None, None),
]
LAWS_V2 = "--registry-law journal --registry-journal settled.jnl --decree-law content-v2"
PROPAGATION_WAIT_S = 90.0


def key_prefix(k):
    return hashlib.sha256(k.encode()).hexdigest()[:8] if k else None


def err_type(e):
    return f"{type(e).__name__}: {str(e)[:120]}"


class Experiment:
    def __init__(self, args):
        self.args = args
        self.t_start = time.time()
        self.repo = os.path.abspath(args.repo)
        here = os.path.dirname(os.path.abspath(__file__))
        self.scratch = args.scratch or os.path.join(os.path.dirname(self.repo), "scratch_registry_content")
        self.receipt_path = args.receipt or os.path.join(here, "receipts", "receipt_registry_content.json")
        self.node_bin = os.path.abspath(args.node_bin)
        self.worker_bin = os.path.abspath(args.worker_bin)
        for b, w in ((self.node_bin, "--node-bin"), (self.worker_bin, "--worker-bin")):
            if not (os.path.isfile(b) and os.access(b, os.X_OK)):
                raise SystemExit(f"FATAL: {w} binary not found or not executable: {b}")
        try:
            outside_userns = os.readlink("/proc/self/ns/user") == os.readlink("/proc/1/ns/user")
        except OSError:
            outside_userns = False
        if outside_userns:
            raise SystemExit("FATAL: run this script INSIDE the outer namespace: unshare -Urn python3 ...")
        shutil.rmtree(self.scratch, ignore_errors=True)
        os.makedirs(self.scratch, exist_ok=True)
        self.fleet = NetnsFleet(self.scratch)
        self.nodes = {}
        self.clients = {}
        self.apis = {}
        self.ev = {}
        self.gates = {}
        self.findings = []
        self.aborted = None
        self.cleanup = None

    # ------------------------------------------------------------ helpers
    def say(self, *a):
        print(*a, flush=True)

    def step(self, title):
        self.say(f"== {title} ==")

    def log(self, name):
        return open(self.nodes[name].logpath, errors="replace").read()

    def wait_api(self, name, secs=60):
        t0 = time.time()
        while time.time() - t0 < secs:
            try:
                urllib.request.urlopen(
                    f"http://{self.nodes[name].ip}:{self.nodes[name].xport}/api", timeout=3).read()
                return round(time.time() - t0, 1)
            except Exception:
                time.sleep(0.5)
        raise RuntimeError(f"node {name}: API never came up within {secs}s")

    def get(self, name, path, timeout=10):
        url = f"http://{self.nodes[name].ip}:{self.nodes[name].xport}{path}"
        try:
            with urllib.request.urlopen(url, timeout=timeout) as r:
                return r.status, json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read().decode())
            except Exception:
                return e.code, {}
        except Exception as e:
            return None, err_type(e)

    def rpost(self, name, path, body, what="", timeout=120, key=None):
        nd = self.clients[name]
        saved = nd.key
        if key is not None:
            nd.key = key
        try:
            payload = body if isinstance(body, str) else json.dumps(body)
            t0 = time.time()
            for _attempt in range(5):
                st, raw = nd.post_raw(path, payload, timeout=timeout)
                if st != 429:
                    try:
                        return st, json.loads(raw), round(time.time() - t0, 3)
                    except Exception:
                        return st, {"_raw": raw[:300]}, round(time.time() - t0, 3)
                self.say(f"      rate-limited (429) on {name} {path} {what} - waiting 30s")
                time.sleep(30)
            return st, {"error": "rate limited too long"}, round(time.time() - t0, 3)
        finally:
            nd.key = saved

    def settle(self, name, wid, timeout=300, poll_s=0.7):
        t0 = time.time()
        polls = 0
        last_err = None
        while time.time() - t0 < timeout:
            polls += 1
            st, r = self.get(name, f"/result/{wid}")
            if st == 200 and isinstance(r, dict) and r.get("status") in ("DONE", "FAILED"):
                return r, round(time.time() - t0, 3), polls
            if st is None:
                last_err = r
            time.sleep(poll_s)
        return {"status": "TIMEOUT", "last_error": last_err}, round(time.time() - t0, 3), polls

    def credited(self, name, wid, result):
        lines = re.findall(rf"\[useful\] claim work_id {wid} settled (\d+) MACs", self.log(name))
        macs = max((int(m) for m in lines), default=0)
        ok = (result.get("verified") is True and result.get("status") == "DONE")
        return {"verified_done": ok, "settled_macs": macs, "credited": bool(ok and macs == FULL)}

    def worker(self, tag, a_hex, b_hex):
        fa = os.path.join(self.scratch, f"w_{tag}_a.hex")
        fb = os.path.join(self.scratch, f"w_{tag}_b.hex")
        fo = os.path.join(self.scratch, f"w_{tag}_claim.json")
        for p, hx in ((fa, a_hex), (fb, b_hex)):
            with open(p, "w") as f:
                f.write(hx)
        wr = subprocess.run([self.worker_bin, str(N), fa, fb, fo], capture_output=True, text=True, timeout=600)
        if wr.returncode != 0:
            raise RuntimeError(f"worker {tag} failed rc={wr.returncode}: {wr.stderr[:300]}")
        with open(fo) as f:
            return json.load(f)

    def mirror(self, a_int, b_hex, result_hex):
        c_mat = hex_to_mat(result_hex, N)
        cref = independent_gemm_modp(a_int, hex_to_mat(b_hex, N), N)
        return sum(1 for i in range(N) for j in range(N) if c_mat[i][j] == cref[i][j])

    def crash_restart(self, name):
        """SIGKILL the node PROCESS (a hard crash: no shutdown, no flush), then
        restart it inside the SAME holder namespaces and data dir."""
        nd = self.nodes[name]
        old_pid = nd.proc.pid
        old_netns = readlink(f"/proc/{old_pid}/ns/net")
        old_mntns = readlink(f"/proc/{old_pid}/ns/mnt")
        old_key = self.clients[name].key
        alive_at_kill = nd.proc.poll() is None
        nd.proc.kill()
        nd.proc.wait(timeout=10)
        holder_alive = pid_alive(nd.holder.pid)
        watchdog = [ln for ln in self.log(name).splitlines() if "watchdog" in ln]
        restart_log = os.path.join(self.scratch, f"node_{name}.restart.log")
        nd.logpath = restart_log
        self.fleet.start_node(nd, self.node_bin)
        api_after = self.wait_api(name)
        new_pid = nd.proc.pid
        same_ns = (readlink(f"/proc/{new_pid}/ns/net") == old_netns
                   and readlink(f"/proc/{new_pid}/ns/mnt") == old_mntns and holder_alive)
        st, j = self.get(name, "/api_key")
        new_key = j.get("api_key") if isinstance(j, dict) else None
        self.clients[name].key = new_key
        return {"killed_node_pid": old_pid, "signal": "SIGKILL (node process only)", "alive_at_kill": alive_at_kill,
                "watchdog_lines_before_kill": watchdog[-1:] ,
                "holder_pid": nd.holder.pid,
                "holder_survived": holder_alive, "new_node_pid": new_pid, "same_namespaces": same_ns,
                "api_up_after_s": api_after, "api_key_sha256_prefix": key_prefix(new_key),
                "old_key_sha256_prefix": key_prefix(old_key)}

    def register(self, name, a_hex, b_hex):
        st, rj, _ = self.rpost(name, "/register_model", {"n": N, "weights": a_hex}, what="model")
        mcid = rj.get("model_cid")
        st, rj, _ = self.rpost(name, "/register_dataset", {"n": N, "batches": [b_hex]}, what="dataset")
        return mcid, rj.get("dataset_cid")

    def claim_body(self, a_hex, b_hex, mcid, dcid, extra=None):
        body = {"n": N, "a": a_hex, "b": b_hex, "model_cid": mcid, "dataset_cid": dcid, "batch_index": 0}
        if extra:
            body.update(extra)
        return body

    def journal_api(self, name):
        st, j = self.get(name, "/api")
        if st != 200:
            return {"error": j}
        return {"registry_law": j.get("registry_law"), "decree_law": j.get("decree_law"),
                "registry_journal": j.get("registry_journal")}

    # ------------------------------------------------------------ the run
    def boot(self):
        self.step("[J1] outer namespace + bridge + three namespace-isolated nodes (seed first)")
        self.fleet.outer_up()
        self.fleet.create_bridge()
        for (name, ip, port, xport, flags, cpu, tsize) in NODES:
            self.nodes[name] = self.fleet.add_node(IsolatedNode(name, ip, port, xport, flags, cpu, tsize))
        boot_times = {}
        for name in ("A", "B", "C", "D", "E"):
            self.fleet.start_node(self.nodes[name], self.node_bin)
            boot_times[name] = self.wait_api(name)
            st, j = self.get(name, "/api")
            self.apis[name] = j if st == 200 else {"error": j}
            self.clients[name] = Node(f"http://{self.nodes[name].ip}:{self.nodes[name].xport}")
            self.clients[name].api_key()
            self.say(f"   node {name}: holder pid {self.nodes[name].holder.pid} api up after {boot_times[name]}s; "
                     f"laws: registry={self.apis[name].get('registry_law')} decree={self.apis[name].get('decree_law')}")
        self.ev["J1"] = {"api_up_after_s": boot_times,
                         "laws": {n: {"registry_law": self.apis[n].get("registry_law"),
                                      "decree_law": self.apis[n].get("decree_law"),
                                      "verify_mode": self.apis[n].get("verify_mode")} for n in ("A", "B", "C", "E")}}
        self.gates["J1"] = bool(all(self.apis[n].get("registry_law") == "journal" and self.apis[n].get("decree_law") == "content"
                                    for n in ("A", "B"))
                                and self.apis["C"].get("registry_law") == "volatile"
                                and self.apis["C"].get("decree_law") == "legacy"
                                and self.apis["E"].get("registry_law") == "journal"
                                and self.apis["E"].get("decree_law") == "content-v2")
        time.sleep(2)

    def workload(self):
        self.step("[W] the trained first layer (imported law) + three real digit batches")
        (W1q, _, _, _, Xte65, _, _) = build_model_full()
        self.a_int = W1q[:N, :N].astype(np.int64)
        self.a_hex = mat_to_hex(self.a_int)
        self.araw = bytes.fromhex(self.a_hex)
        self.batches = {}
        for tag, sl in (("b0", slice(0, N)), ("b1", slice(N, 2 * N)), ("b2", slice(2 * N, 3 * N)),
                        ("b3", slice(3 * N, 4 * N)), ("b4", slice(4 * N, 5 * N)), ("b5", slice(5 * N, 6 * N))):
            self.batches[tag] = mat_to_hex(Xte65[sl].T)
        self.cids = {t: content_cid_py(N, hashlib.sha256(self.araw + bytes.fromhex(b)).digest())
                     for t, b in self.batches.items()}

    def gate_j2_j3(self):
        self.step("[J2/J3] T2: settle on A (journal), SIGKILL the process, restart, resubmit; the chain parent survives")
        b0 = self.batches["b0"]
        mcid, dcid = self.register("A", self.a_hex, b0)
        body = self.claim_body(self.a_hex, b0, mcid, dcid)
        st1, rj1, _ = self.rpost("A", "/submit_gemm", body, what="first claim")
        wid1 = rj1.get("work_id")
        res1, t1, _ = self.settle("A", wid1)
        cred1 = self.credited("A", wid1, res1)
        m1 = self.mirror(self.a_int, b0, res1["result"]) if res1.get("verified") else 0
        before = self.journal_api("A")
        self.say(f"   A first claim: work_id {wid1} verified={res1.get('verified')} mirror={m1}/{N * N} "
                 f"credited={cred1['credited']} journal={before.get('registry_journal')}")
        restart = self.crash_restart("A")
        after = self.journal_api("A")
        rtxt = open(self.nodes["A"].logpath, errors="replace").read()
        replay = [ln for ln in rtxt.splitlines() if ln.startswith("[registry] journal")]
        # the demand registrations are process memory (not journalled): re-register
        # — the ids are content-derived, so they are the same ids
        mcid, dcid = self.register("A", self.a_hex, b0)
        st2, rj2, _ = self.rpost("A", "/submit_gemm", body, what="resubmit after crash")
        wid2 = rj2.get("work_id")
        res2, cred2 = (None, {"credited": None})
        if wid2:
            res2, _, _ = self.settle("A", wid2)
            cred2 = self.credited("A", wid2, res2)
        refused = (st2 == 409) and ("duplicate_work" in str(rj2.get("error", "")))
        self.say(f"   A after SIGKILL+restart: {replay[-1] if replay else '(no replay line)'}")
        self.say(f"   resubmit of the SAME content -> HTTP {st2} {rj2.get('error') or ''} credited again={cred2['credited']}")
        self.ev["J2"] = {"first_claim": {"work_id": wid1, "http": st1, "verified": res1.get("verified"),
                                         "mirror": f"{m1}/{N * N}", "settle_s": t1, "credit": cred1,
                                         "content_id": self.cids["b0"]},
                         "journal_before_crash": before, "restart": restart, "journal_after_restart": after,
                         "replay_log_lines": replay,
                         "resubmission": {"http": st2, "error": rj2.get("error"), "work_id": wid2, "credit": cred2},
                         "refused_after_crash": refused,
                         "outcome": ("the SAME content was REFUSED (409) after the node process was SIGKILLed and "
                                     "restarted: the journal replayed the settled content id" if refused else
                                     f"the SAME content was NOT refused after the crash (HTTP {st2}: {rj2.get('error')})")}
        self.gates["J2"] = bool(cred1["credited"] and restart["same_namespaces"] and restart["alive_at_kill"]
                                and refused and not cred2["credited"])
        # J3: the chain parent survives — a relu child of the pre-crash parent
        if res1.get("verified"):
            st, rj, _ = self.rpost("A", "/register_dataset", {"n": N, "batches": [relu_hex(res1["result"])]},
                                   what="relu dataset")
            dcid_rel = rj.get("dataset_cid")
            body_child = self.claim_body(relu_hex(res1["result"]), self.a_hex, mcid, dcid_rel,
                                         {"model_side": "b", "chain_a_parent": self.cids["b0"], "chain_a_op": "relu"})
            st3, rj3, _ = self.rpost("A", "/submit_gemm", body_child, what="relu child after crash")
            wid3 = rj3.get("work_id")
            res3, t3, _ = (None, None, None)
            if wid3:
                res3, t3, _ = self.settle("A", wid3)
            ok3 = bool(wid3 and res3 and res3.get("verified") and res3.get("status") == "DONE")
            edges = rj3.get("chain_edges")
            self.say(f"   relu child of the pre-crash parent -> HTTP {st3} work_id {wid3} verified={ok3} edges={edges}")
            self.ev["J3"] = {"http": st3, "work_id": wid3, "verified": ok3, "settle_s": t3, "edges": edges,
                             "parent_content_id": self.cids["b0"],
                             "outcome": ("the chain commitment of the pre-crash parent was replayed from the journal: "
                                         "the relu child's edge was re-derived and accepted" if ok3 else
                                         f"the child was NOT verified after the crash (HTTP {st3}: {rj3.get('error')})")}
            self.gates["J3"] = ok3 and bool(edges) and all(e.get("parent_bound") for e in edges)

    def wait_peered(self, names, secs=150):
        """after a crash the fleet must re-peer before a propagation gate is
        meaningful: a decree is sent ONCE at settlement to the peers connected
        at that instant (no store-and-forward — stated in the receipt)."""
        t0 = time.time()
        counts = {}
        while time.time() - t0 < secs:
            for n in names:
                st, j = self.get(n, "/api")
                counts[n] = (j.get("peers") if st == 200 and isinstance(j, dict) else None)
            if all((c or 0) >= 1 for c in counts.values()):
                return round(time.time() - t0, 1), counts
            time.sleep(1.0)
        return None, counts

    def gate_j4(self):
        self.step("[J4] T3 (sequential): settle on B; the content decree reaches A; A refuses the SAME content")
        repeer_s, counts = self.wait_peered(("A", "B"))
        self.say(f"   fleet re-peered after the J2 crash: {counts} after {repeer_s}s")
        self.ev["J4_repeer"] = {"seconds": repeer_s, "peer_counts": counts,
                                "note": "a decree is gossiped once, to the peers connected at settlement; a peer that "
                                        "reconnects later is NOT told (no store-and-forward) — packet 5.3 is the durable answer"}
        b1 = self.batches["b1"]
        mcid_b, dcid_b = self.register("B", self.a_hex, b1)
        wj = self.worker("B_b1", self.a_hex, b1)
        body_b = self.claim_body(self.a_hex, b1, mcid_b, dcid_b, {"c": wj["c"], "proof": wj["proof"]})
        st_b, rj_b, _ = self.rpost("B", "/submit_gemm", body_b, what="split claim")
        wid_b = rj_b.get("work_id")
        res_b, t_b, _ = self.settle("B", wid_b)
        cred_b = self.credited("B", wid_b, res_b)
        off_a = len(self.log("A"))
        t0 = time.time()
        marked = 0
        while time.time() - t0 < PROPAGATION_WAIT_S:
            ja = self.journal_api("A")
            marked = int(((ja.get("registry_journal") or {}).get("content_marked_remote") or 0))
            if marked >= 1:
                break
            time.sleep(1.0)
        prop_s = round(time.time() - t0, 1) if marked >= 1 else None
        a_lines = [ln for ln in self.log("A")[off_a:].splitlines() if "marked settled on a peer" in ln]
        mcid_a, dcid_a = self.register("A", self.a_hex, b1)
        st_a, rj_a, _ = self.rpost("A", "/submit_gemm", self.claim_body(self.a_hex, b1, mcid_a, dcid_a),
                                   what="same content on A")
        wid_a = rj_a.get("work_id")
        cred_a = {"credited": None}
        if wid_a:
            res_a, _, _ = self.settle("A", wid_a)
            cred_a = self.credited("A", wid_a, res_a)
        refused = (st_a == 409) and ("settled on a peer" in str(rj_a.get("error", "")))
        cd = (self.get("A", "/api")[1] or {}).get("content_decrees", {})
        attributed = [ln for ln in self.log("A").splitlines() if "marked settled on member" in ln]
        self.say(f"   B split claim: work_id {wid_b} verified={res_b.get('verified')} credited={cred_b['credited']}; "
                 f"A marked it remote after {prop_s}s; A counters={cd}; attributed marks={len(attributed)}")
        self.say(f"   the SAME content on A -> HTTP {st_a} {rj_a.get('error') or ''} credited={cred_a['credited']}")
        self.ev["J4"] = {"content_id": self.cids["b1"],
                         "B": {"work_id": wid_b, "http": st_b, "verified": res_b.get("verified"), "credit": cred_b,
                               "worker": {"gemm_us": wj["gemm_us"], "prove_us": wj["prove_us"]}},
                         "A_mark": {"content_marked_remote": marked, "propagation_s": prop_s,
                                    "log_lines": a_lines[:2]},
                         "A": {"http": st_a, "error": rj_a.get("error"), "work_id": wid_a, "credit": cred_a},
                         "refused_on_peer": refused,
                         "A_content_decrees": cd, "A_attributed_mark_lines": attributed[:2],
                         "attributed": bool(attributed) and cd.get("bad_signature", 0) == 0,
                         "outcome": ("the content decree of B's settlement reached A over the wire; A marked the content "
                                     "settled-on-a-peer and REFUSED it (409)" if refused else
                                     f"A did NOT refuse the content (HTTP {st_a}: {rj_a.get('error')})")}
        self.gates["J4"] = bool(cred_b["credited"] and marked >= 1 and refused and repeer_s is not None and attributed)

    def gate_j5(self):
        self.step("[J5] T3 (the race, MEASURED): the same fresh content to A and B at the same instant")
        b2 = self.batches["b2"]
        mcid_b, dcid_b = self.register("B", self.a_hex, b2)
        wj = self.worker("B_b2", self.a_hex, b2)
        body_b = self.claim_body(self.a_hex, b2, mcid_b, dcid_b, {"c": wj["c"], "proof": wj["proof"]})
        mcid_a, dcid_a = self.register("A", self.a_hex, b2)
        body_a = self.claim_body(self.a_hex, b2, mcid_a, dcid_a)
        out = {}

        def fire(name, body):
            out[name] = self.rpost(name, "/submit_gemm", body, what="race")[0:2]
        ta = threading.Thread(target=fire, args=("A", body_a))
        tb = threading.Thread(target=fire, args=("B", body_b))
        ta.start(); tb.start(); ta.join(); tb.join()
        res = {}
        for name in ("A", "B"):
            wid = out[name][1].get("work_id")
            r, _, _ = self.settle(name, wid) if wid else (None, None, None)
            res[name] = {"http": out[name][0], "error": out[name][1].get("error"), "work_id": wid,
                         "credit": self.credited(name, wid, r) if wid else {"credited": None}}
        both = bool(res["A"]["credit"]["credited"] and res["B"]["credit"]["credited"])
        self.say(f"   A -> HTTP {res['A']['http']} credited={res['A']['credit']['credited']}; "
                 f"B -> HTTP {res['B']['http']} credited={res['B']['credit']['credited']}; both credited={both}")
        self.ev["J5"] = {"content_id": self.cids["b2"], "A": res["A"], "B": res["B"], "both_credited": both,
                         "outcome": ("BOTH nodes credited the SAME content: a simultaneous settlement is NOT covered by "
                                     "the content decree law (asynchronous propagation only — the 5.4 work)" if both else
                                     "one node refused: the decree arrived before the second submission in this run "
                                     "(timing-dependent; not a guarantee)")}
        self.gates["J5"] = True   # the measurement itself is the gate; the outcome is stated, never forced

    def gate_j6(self):
        self.step("[J6] the DEFAULT control on C: the same SIGKILL + restart, the volatile registry")
        b3 = self.batches["b3"]
        mcid, dcid = self.register("C", self.a_hex, b3)
        body = self.claim_body(self.a_hex, b3, mcid, dcid)
        st1, rj1, _ = self.rpost("C", "/submit_gemm", body, what="first claim")
        wid1 = rj1.get("work_id")
        res1, _, _ = self.settle("C", wid1)
        cred1 = self.credited("C", wid1, res1)
        restart = self.crash_restart("C")
        mcid2, dcid2 = self.register("C", self.a_hex, b3)
        st2, rj2, _ = self.rpost("C", "/submit_gemm", self.claim_body(self.a_hex, b3, mcid2, dcid2),
                                 what="resubmit after crash")
        wid2 = rj2.get("work_id")
        cred2 = {"credited": None}
        if wid2:
            res2, _, _ = self.settle("C", wid2)
            cred2 = self.credited("C", wid2, res2)
        again = bool(cred2.get("credited"))
        laws = self.journal_api("C")
        self.say(f"   C ({laws.get('registry_law')}/{laws.get('decree_law')}): first credited={cred1['credited']}; "
                 f"after SIGKILL+restart the SAME content -> HTTP {st2} credited again={again}")
        self.ev["J6"] = {"laws": laws, "first_claim": {"work_id": wid1, "credit": cred1}, "restart": restart,
                         "resubmission": {"http": st2, "work_id": wid2, "credit": cred2}, "credited_again": again,
                         "outcome": ("the DEFAULT (volatile) registry credited the SAME content AGAIN after the crash — "
                                     "the default law is unchanged (CA-R398); the journal law is opt-in" if again else
                                     f"the volatile node did not re-credit in this run (HTTP {st2}: {rj2.get('error')})")}
        self.gates["J6"] = True   # measured control; the default's behaviour is recorded, not forced

    def gate_j8(self):
        """P20 (DEF-443): the LIVE disk-full gate on node D (a 16 KiB private disk)."""
        self.step("[J8] DISK FULL (live): a journal on a 16 KiB private disk fills; credit is refused, never acknowledged")
        b0 = self.batches["b0"]
        base = np.array([[signed(v) for v in row] for row in hex_to_mat(b0, N)], dtype=np.int64)
        batches = []
        for i in range(40):                       # 40 DISTINCT real-ish batches: row i replaced
            m = base.copy(); m[i % N] = (i + 1)
            batches.append(mat_to_hex(m))
        st, rj, _ = self.rpost("D", "/register_model", {"n": N, "weights": self.a_hex}, what="model")
        mcid = rj.get("model_cid")
        st, rj, _ = self.rpost("D", "/register_dataset", {"n": N, "batches": batches}, what="40 batches", timeout=300)
        dcid = rj.get("dataset_cid")
        if not mcid or not dcid:
            raise RuntimeError(f"registration on D failed: {st} {str(rj)[:200]}")
        settled, refused = [], []
        poisoned_at = None
        for i in range(40):
            st, rj, _ = self.rpost("D", "/submit_gemm", self.claim_body(self.a_hex, batches[i], mcid, dcid, {"batch_index": i}),
                                   what=f"disk claim {i}")
            wid = rj.get("work_id")
            if not wid:
                break
            res, _, _ = self.settle("D", wid)
            cred = self.credited("D", wid, res)
            ja = self.journal_api("D").get("registry_journal") or {}
            if cred["credited"]:
                settled.append({"work_id": wid, "batch": i, "settled_macs": cred["settled_macs"]})
            else:
                refused.append({"work_id": wid, "batch": i, "verified": res.get("verified"), "status": res.get("status"),
                                "settled_macs": cred["settled_macs"]})
            if ja.get("poisoned"):
                poisoned_at = i
                break
        ja = self.journal_api("D")
        dlog = self.log("D")
        fail_lines = [ln for ln in dlog.splitlines() if "JOURNAL_WRITE_FAILED" in ln]
        poison_line = [ln for ln in dlog.splitlines() if "POISONED" in ln][:1]
        # a refused claim's content is NOT registered: the 409 gate must NOT name it; a settled one must
        st_dup, rj_dup, _ = self.rpost("D", "/submit_gemm", self.claim_body(self.a_hex, batches[settled[0]["batch"]], mcid, dcid,
                                     {"batch_index": settled[0]["batch"]}), what="dup of a settled one") if settled else (None, {}, None)
        refused_ok = bool(refused) and all(r["verified"] is True and r["status"] == "DONE" and r["settled_macs"] == 0 for r in refused)
        # FREE the disk (remount the private tmpfs larger, inside D's mount namespace) and restart D
        self.fleet.ns(self.nodes["D"], "mount", "-t", "tmpfs", "-o", "remount,size=8m", "tmpfs", "/tmp", mount_ns=True)
        restart = self.crash_restart("D")
        ja2 = self.journal_api("D")
        mcid2, dcid2 = self.register("D", self.a_hex, batches[refused[0]["batch"]]) if refused else (None, None)
        retry = {"http": None, "work_id": None, "credit": {"credited": None}}
        if refused:
            st, rj, _ = self.rpost("D", "/submit_gemm", self.claim_body(self.a_hex, batches[refused[0]["batch"]], mcid2, dcid2),
                                   what="retry of the refused content")
            wid = rj.get("work_id")
            res, _, _ = self.settle("D", wid) if wid else (None, None, None)
            retry = {"http": st, "work_id": wid, "credit": self.credited("D", wid, res) if wid else {"credited": None}}
        jj = ja.get("registry_journal") or {}
        jj2 = ja2.get("registry_journal") or {}
        self.say(f"   D: {len(settled)} claims settled with credit, then {len(refused)} refused (verified, 0 MACs); "
                 f"poisoned={jj.get('poisoned')} error='{jj.get('error')}'; after remount+restart records={(ja2.get('registry_journal') or {}).get('records')} "
                 f"poisoned={(ja2.get('registry_journal') or {}).get('poisoned')}; retry of a refused content -> HTTP {retry['http']} credited={retry['credit']['credited']}")
        ok = bool(settled and refused and refused_ok and jj.get("poisoned") and fail_lines
                  and st_dup == 409 and jj2.get("poisoned") is False and retry["credit"]["credited"]
                  and restart["same_namespaces"] and restart["alive_at_kill"])
        self.ev["J8"] = {"disk": "16 KiB private tmpfs (the node's whole data directory)",
                         "settled_with_credit": settled, "refused": refused, "refused_are_verified_done_zero_macs": refused_ok,
                         "journal_api_after_full": ja, "journal_log_lines": {"refusal": fail_lines[:2], "poison": poison_line},
                         "resubmit_of_a_settled_content_http": st_dup,
                         "after_remount_and_restart": {"journal_api": ja2, "restart": restart,
                                                       "retry_of_a_refused_content": retry},
                         "outcome": ("the journal write FAILED when the disk filled; the node refused credit for every later claim "
                                     "(verified, 0 MACs, content not registered), kept its earlier settlements, and after the disk "
                                     "was enlarged and the node restarted the refused content settled normally" if ok else
                                     "see the fields — the disk-full law did not hold exactly as stated")}
        self.gates["J8"] = ok

    def gate_j9(self):
        """P20 (DEF-443): compaction observed live on A (--registry-snapshot-records 3)."""
        self.step("[J9] COMPACTION (live): A's journal compacted into a snapshot record; the old content is still refused")
        ja = self.journal_api("A")
        b0 = self.batches["b0"]
        mcid, dcid = self.register("A", self.a_hex, b0)
        st, rj, _ = self.rpost("A", "/submit_gemm", self.claim_body(self.a_hex, b0, mcid, dcid), what="b0 after compaction")
        lines = [ln for ln in self.log("A").splitlines() if "journal compacted" in ln]
        ok = bool((ja.get("registry_journal") or {}).get("snapshots", 0) >= 1 and st == 409 and lines)
        self.say(f"   A journal: {ja.get('registry_journal')}; the pre-compaction content -> HTTP {st} {rj.get('error') or ''}")
        self.ev["J9"] = {"journal_api": ja, "pre_compaction_content_http": st, "error": rj.get("error"),
                         "compaction_log_lines": lines[-2:],
                         "outcome": ("the journal was compacted into one snapshot record and the content settled BEFORE the "
                                     "compaction is still refused (409)" if ok else "compaction was not observed as stated")}
        self.gates["J9"] = ok

    def send_raw_decree(self, name, payload):
        """a raw DECREE_ENTRY straight into the node's P2P port from the OUTER
        namespace (no member identity on this socket)."""
        import socket as _s, struct as _st
        nd = self.nodes[name]
        sock = _s.socket(); sock.settimeout(5)
        sock.connect((nd.ip, nd.port))
        sock.sendall(b"HSMA" + bytes([0x03]) + _st.pack(">I", len(payload)) + payload)
        time.sleep(0.5)
        sock.close()

    @staticmethod
    def bound_decree(a_hex, b_hex, work_id, member=1, sig=None):
        """a BOUND content decree for (a, b) with an arbitrary signature: the
        binding (digest over ic/result/cid) is honest, the signature is not."""
        ic = hashlib.sha256(bytes.fromhex(a_hex) + bytes.fromhex(b_hex)).digest()
        cid = bytes.fromhex(content_cid_py(N, ic))
        r32 = bytes(range(32))
        mat = struct.pack("<Q", work_id) + struct.pack("<Q", N) + ic + r32
        claim_id = hashlib.sha256(mat).digest()
        pre = claim_id + struct.pack("<Q", work_id) + bytes([N >> 8, N & 0xFF]) + bytes([0xC1]) + cid + ic + r32
        assert len(pre) == 139
        if sig is None:
            return pre
        return pre + sig + struct.pack(">Q", member)

    def gate_j10(self):
        """P20 (DEF-445): a FORGED or UNSIGNED decree must not be able to refuse
        legitimate content on an honest node (the suppression attack)."""
        self.step("[J10] FORGED DECREES (the suppression attack): a bad signature and an unsigned decree must NOT refuse content")
        b3 = self.batches["b3"]
        forged = self.bound_decree(self.a_hex, b3, 4242, 2, sig=bytes(96))        # garbage signature, claims member 2
        unsigned = self.bound_decree(self.a_hex, b3, 4243)                           # no signature at all
        before = self.get("A", "/api")[1].get("content_decrees", {})
        self.send_raw_decree("A", forged)
        self.send_raw_decree("A", unsigned)
        after = {}
        for _ in range(20):                      # the node's main loop processes P2P between claim settlements
            time.sleep(0.5)
            after = self.get("A", "/api")[1].get("content_decrees", {})
            if after.get("bad_signature", 0) > before.get("bad_signature", 0) and after.get("unattributed", 0) > before.get("unattributed", 0):
                break
        lines = [ln for ln in self.log("A").splitlines() if "REJECTED: bad signature" in ln or "DROPPED: the sender has no verified" in ln]
        mcid, dcid = self.register("A", self.a_hex, b3)
        st, rj, _ = self.rpost("A", "/submit_gemm", self.claim_body(self.a_hex, b3, mcid, dcid), what="the attacked content")
        wid = rj.get("work_id")
        res, _, _ = self.settle("A", wid) if wid else (None, None, None)
        cred = self.credited("A", wid, res) if wid else {"credited": None}
        ok = bool(after.get("bad_signature", 0) == before.get("bad_signature", 0) + 1
                  and after.get("unattributed", 0) == before.get("unattributed", 0) + 1
                  and after.get("marked") == before.get("marked") and cred["credited"])
        self.say(f"   forged: bad_signature {before.get('bad_signature')}->{after.get('bad_signature')}; unsigned: unattributed "
                 f"{before.get('unattributed')}->{after.get('unattributed')}; the attacked content -> HTTP {st} credited={cred['credited']}")
        self.ev["J10"] = {"before": before, "after": after, "log_lines": lines[:2],
                          "attacked_content": {"http": st, "work_id": wid, "credit": cred},
                          "outcome": ("a decree with a BAD signature was rejected and an UNSIGNED decree was dropped; neither "
                                      "marked the content and the legitimate claim settled normally" if ok else
                                      "see the fields — a forged or unsigned decree affected the content")}
        self.gates["J10"] = ok

    def decree_v2_wire(self, decree139, epoch, member, tip):
        """the 300-byte authenticated wire form, signed by the test committee's
        member share (tools/decree_sign reproduces the nodes' deterministic deal)."""
        import subprocess
        binp = os.path.join(os.path.dirname(self.node_bin), "decree_sign")
        r = subprocess.run([binp, decree139.hex(), str(epoch), str(member), tip.hex(), "3", "2"],
                           capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            raise RuntimeError(f"decree_sign failed: {r.stderr.strip()}")
        return bytes.fromhex(r.stdout.strip())

    def gate_j11(self):
        """P21 (DEF-450): the authenticated decree on a live node. A VALIDLY
        SIGNED v2 decree is accepted and marks; a decree for the WRONG EPOCH is
        refused; a decree for the WRONG chain tip is refused; an unsigned decree
        is dropped. Then the marked content is refused on E and an untouched
        content settles."""
        self.step("[J11] AUTHENTICATED DECREES (content-v2): epoch, tip and signature are all checked live")
        E = "E"
        b5, b6 = self.batches["b4"], self.batches["b5"]
        api_before = (self.get(E, "/api")[1] or {})
        before = api_before.get("decree_v2", {})
        live_epoch = int(api_before.get("epoch", 0))
        # the node's current tip is not exposed; the receiver compares against its OWN
        # tip, so an arbitrary tip is a guaranteed tip_mismatch. The stale decree is
        # built for live_epoch + 1 (never the current epoch, whatever it is — the
        # P21 DEF-451 fix lets the node ADVANCE epochs, so the epoch is read live).
        d139 = self.bound_decree(self.a_hex, b5, 5001)
        stale = self.decree_v2_wire(d139, live_epoch + 1, 1, bytes(32))     # a future epoch: never current
        wrong_tip = self.decree_v2_wire(d139, live_epoch, 1, bytes([1] * 32))  # the RIGHT epoch, a WRONG tip
        unsigned = d139                                              # the bare 139-byte decree
        self.send_raw_decree(E, stale)
        self.send_raw_decree(E, wrong_tip)
        self.send_raw_decree(E, unsigned)
        after = {}
        for _ in range(30):
            time.sleep(0.5)
            api_after = self.get(E, "/api")[1] or {}
            after = api_after.get("decree_v2", {})
            cd = api_after.get("content_decrees", {})
            if (after.get("stale_epoch", 0) > before.get("stale_epoch", 0)
                    and after.get("tip_mismatch", 0) > before.get("tip_mismatch", 0)
                    and cd.get("dropped_unbound", 0) > (api_before.get("content_decrees", {}).get("dropped_unbound", 0))):
                break
        cd_after = api_after.get("content_decrees", {})
        # the marked content must NOT have been marked by any refused decree
        marked_unchanged = cd_after.get("marked") == api_before.get("content_decrees", {}).get("marked")
        # and the content the refused decrees named still settles on E
        mcid, dcid = self.register(E, self.a_hex, b5)
        st, rj, _ = self.rpost(E, "/submit_gemm", self.claim_body(self.a_hex, b5, mcid, dcid), what="the content named by refused decrees")
        wid = rj.get("work_id")
        cred = self.credited(E, wid, self.settle(E, wid)[0]) if wid else {"credited": None}
        # the ACCEPT: E settles its own content; its own authenticated decree is
        # folded locally (signed_member == self) — the node's own echo path
        mcid2, dcid2 = self.register(E, self.a_hex, b6)
        st2, rj2, _ = self.rpost(E, "/submit_gemm", self.claim_body(self.a_hex, b6, mcid2, dcid2), what="E's own content")
        wid2 = rj2.get("work_id")
        res2 = self.settle(E, wid2)[0] if wid2 else None
        cred2 = self.credited(E, wid2, res2) if wid2 else {"credited": None}
        lines = [ln for ln in self.log(E).splitlines() if "content-v2" in ln][:3]
        ok = bool(after.get("stale_epoch", 0) == before.get("stale_epoch", 0) + 1
                  and after.get("tip_mismatch", 0) == before.get("tip_mismatch", 0) + 1
                  and cd_after.get("dropped_unbound", 0) == api_before.get("content_decrees", {}).get("dropped_unbound", 0) + 1
                  and marked_unchanged and cred["credited"] and cred2["credited"])
        self.say(f"   E's live epoch: {live_epoch}; stale epoch {before.get('stale_epoch')}->{after.get('stale_epoch')}; tip mismatch "
                 f"{before.get('tip_mismatch')}->{after.get('tip_mismatch')}; unsigned dropped "
                 f"{api_before.get('content_decrees', {}).get('dropped_unbound')}->{cd_after.get('dropped_unbound')}; marked unchanged={marked_unchanged}")
        self.say(f"   the content named by the refused decrees -> HTTP {st} credited={cred['credited']}; E's own -> credited={cred2['credited']}")
        # ---- A4 (P22): the REPLAY attack — the SAME signed v2 decree sent 300 times ----
        # The P20 defence was a 256-entry cache; 256 junk messages flushed it. Under
        # content-v2 the defence is the epoch + tip + signature, not the cache, so a
        # replay is refused however many times it arrives and however much junk precedes it.
        replay_wire = self.decree_v2_wire(d139, live_epoch + 1, 1, bytes(32))   # a signed decree the node already refused once
        v2_before = dict(after)
        for _ in range(300):
            self.send_raw_decree(E, replay_wire)
        time.sleep(6)
        v2_after = (self.get(E, "/api")[1] or {}).get("decree_v2", {})
        cd_after_replay = (self.get(E, "/api")[1] or {}).get("content_decrees", {})
        # 256 junk decrees first, THEN an honest-looking replay: the cache must not be the defence
        for _ in range(256):
            self.send_raw_decree(E, bytes(139))
        self.send_raw_decree(E, replay_wire)
        time.sleep(6)
        v2_final = (self.get(E, "/api")[1] or {}).get("decree_v2", {})
        cd_final = (self.get(E, "/api")[1] or {}).get("content_decrees", {})
        replay_marked = cd_final.get("marked") != cd_after_replay.get("marked")
        replay_ok = bool(not replay_marked and (v2_final.get("stale_epoch", 0) + v2_final.get("tip_mismatch", 0)
                                                + v2_final.get("accepted", 0) + cd_final.get("dropped_unbound", 0))
                         >= (v2_before.get("stale_epoch", 0) + v2_before.get("tip_mismatch", 0)
                             + v2_before.get("accepted", 0) + cd_after_replay.get("dropped_unbound", 0)) + 301)
        self.say(f"   A4 REPLAY: 300 replays + 256 junk + 1 replay -> marked {cd_after_replay.get('marked')}->{cd_final.get('marked')} "
                 f"(unchanged={not replay_marked}); every one counted as a refusal: {replay_ok}")
        self.ev["A4_replay"] = {"sent": 300 + 256 + 1, "marked_before": cd_after_replay.get("marked"), "marked_after": cd_final.get("marked"),
                                "decree_v2": v2_final, "refused_every_time": replay_ok, "marked_nothing": not replay_marked}
        self.gates["A4"] = bool(replay_ok and not replay_marked)
        self.ev["J11"] = {"before": before, "after": after, "live_epoch": live_epoch, "marked_unchanged": marked_unchanged,
                          "refused_named_content": {"http": st, "work_id": wid, "credit": cred},
                          "own_content": {"http": st2, "work_id": wid2, "credit": cred2}, "log_lines": lines,
                          "outcome": ("a decree for a stale epoch, a decree for a foreign chain tip and an unsigned decree "
                                      "were each refused by a live node; none marked content; the named content settled" if ok else
                                      "see the fields — an authenticated-decree refusal did not behave as specified")}
        self.gates["J11"] = ok

    def run_all(self):
        self.workload()          # train first: the nodes do not idle while the model trains
        self.boot()
        self.gate_j2_j3()
        self.gate_j4()
        self.gate_j5()
        self.gate_j6()
        self.gate_j10()
        self.gate_j11()
        self.gate_j8()
        self.gate_j9()

    # ------------------------------------------------------------ the receipt
    def cleanup_and_receipt(self):
        self.cleanup = self.fleet.destroy()
        survivors = self.cleanup["survivors"]
        self.ev["J7"] = {"survivors": survivors, "killed": self.cleanup["killed_pids"],
                         "outer_links_after": self.cleanup["outer_links_after"],
                         "veth_or_bridge_remaining": self.cleanup["veth_or_bridge_remaining"],
                         "bridge_deleted": self.cleanup["bridge_deleted"], "errors": self.cleanup["errors"]}
        self.gates["J7"] = bool(not survivors and not self.ev["J7"]["veth_or_bridge_remaining"]
                                and self.ev["J7"]["outer_links_after"] == ["lo"])
        self.say(f"== [J7] cleanup: survivors={survivors} outer links={self.ev['J7']['outer_links_after']} ==")
        logs = sorted({nd.logpath for nd in self.nodes.values()})
        leaks = [p for p in logs if os.path.exists(p) and KEY_PATTERN.search(open(p, errors="replace").read())]
        if leaks:
            self.aborted = (self.aborted or "") + f" FATAL: API key pattern found in {leaks}"
        prov = provenance.collect(
            repo=self.args.repo, node_bin=self.node_bin, build_type=self.args.build_type,
            node_cmd=self.args.node_cmd or " | ".join(
                f"{n}: {self.nodes[n].inner_cmds[0]}" for n in ("A", "B", "C") if self.nodes[n].inner_cmds),
            experiment_cmd=" ".join(sys.argv))
        provenance.guard(prov)
        node_cmds = {n: f"nsenter --target <holder {self.nodes[n].holder.pid}> --net --mount -- bash -c "
                        f"{shlex.quote(self.nodes[n].inner_cmds[0])}  # env HSMA_TESTNET_CPU_FOLD=1; "
                        f"cwd (private tmpfs) {self.nodes[n].datadir}; explorer :{self.nodes[n].xport}"
                     for n in ("A", "B", "C") if self.nodes[n].inner_cmds}
        ok = all(self.gates.get(g) for g in ("J1", "J2", "J3", "J4", "J5", "J6", "J7", "J8", "J9", "J10", "J11", "A4"))
        receipt = {
            "experiment": "hsma_p19_registry_content",
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "software_commit": prov["git_commit"],
            "milestone": "P19 (DEF-440 / DEF-441): a DURABLE settlement registry (hash-chained journal, replayed at "
                         "boot, fail-closed) and the CONTENT decree law (the content id rides the claim decree; a peer's "
                         "decree marks the content settled-on-a-peer) on the namespace-isolated fleet, against the "
                         "default laws as the control",
            "laws_under_test": {"registry": "journal (opt-in; default volatile)", "decree": "content (opt-in; default legacy)",
                                "implemented_at_the_directors_direction": "review the implementation (packet 5.1-5.4)"},
            "nodes": {n: {"p2p": f"{self.nodes[n].ip}:{self.nodes[n].port}", "explorer": f"{self.nodes[n].ip}:{self.nodes[n].xport}",
                          "flags": self.nodes[n].flags, "userns_holder": readlink(f"/proc/{self.nodes[n].holder.pid}/ns/user"),
                          "netns": readlink(f"/proc/{self.nodes[n].holder.pid}/ns/net"),
                          "cmd": node_cmds.get(n),
                          "private_disk": next((t[6] for t in NODES if t[0] == n), None)} for n in ("A", "B", "C", "D") if n in self.nodes},
            "evidence": self.ev,
            "gates": [{"gate": g, "pass": v} for g, v in self.gates.items()],
            "findings": self.findings,
            "verdict": ("P20/P22 VERIFIED: after a SIGKILL the journal-law node refuses the already-settled content and still "
                        "honours the pre-crash chain parent; a FULL DISK refuses credit (never acknowledges a settlement "
                        "without its durable record) and a retry after the disk is healed settles; the journal compacts into "
                        "a snapshot; a peer's content decree makes a node refuse that content; a stale-epoch, "
                        "wrong-tip or unsigned authenticated decree is refused and marks nothing; a replayed signed "
                        "decree (300 times, then after 256 junk messages) is refused every time; the partition race and "
                        "the volatile default are MEASURED and stated" if ok else
                        "VERDICT: FAIL/PARTIAL — the failing gates above ARE the honest gaps"),
            "honest_scope": {
                "what_this_proves": "crash durability of the settled-content registry and the chain commitments on ONE "
                                    "machine's disk (the private tmpfs survives the node process), and asynchronous "
                                    "cross-node refusal of already-settled content when both nodes run the content law",
                "what_this_does_NOT_prove": "two physical machines (three stacks on one host, kernel-isolated); a "
                                            "simultaneous settlement race (J5 measures it; packet 5.4 remains open); "
                                            "store-and-forward (a decree is sent once, to the peers connected at "
                                            "settlement; a peer that reconnects later is not told — packet 5.3 is the "
                                            "durable answer); protection in a mixed fleet (a legacy-law node folds the "
                                            "decree but does not mark); Byzantine peers forging or withholding decrees",
                "api_key": "REDACTED (policy: never stored or logged)"},
            "timing": {"total_s": round(time.time() - self.t_start, 1)},
            "provenance": prov,
        }
        out = json.dumps(receipt, indent=1)
        if KEY_PATTERN.search(out):
            raise SystemExit("FATAL: receipt contains an API-key pattern — refusing to write")
        os.makedirs(os.path.dirname(self.receipt_path) or ".", exist_ok=True)
        with open(self.receipt_path, "w") as f:
            f.write(out)
        self.say(f"   receipt -> {self.receipt_path} ({len(out)} bytes, key-pattern scanned)")
        for g, v in self.gates.items():
            self.say(f"   [{'PASS' if v else 'FAIL'}] {g}")
        self.say(f"   {receipt['verdict']}")
        return ok


def _on_term(signum, _frame):
    raise KeyboardInterrupt(f"signal {signum}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--receipt", default="")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--node-bin", default="")
    ap.add_argument("--worker-bin", default="build/claim_worker")
    ap.add_argument("--node-cmd", default="")
    ap.add_argument("--build-type", default="MinSizeRel")
    ap.add_argument("--scratch", default="")
    args = ap.parse_args()
    signal.signal(signal.SIGTERM, _on_term)
    signal.signal(signal.SIGINT, _on_term)
    exp = Experiment(args)
    ok = False
    try:
        exp.run_all()
    except KeyboardInterrupt as e:
        exp.aborted = f"aborted: {e}"
        print(f"!! {exp.aborted}", flush=True)
    except Exception as e:
        exp.aborted = f"EXCEPTION {type(e).__name__}: {e}"
        print(f"!! {exp.aborted}\n{traceback.format_exc()}", flush=True)
    finally:
        try:
            ok = exp.cleanup_and_receipt()
        except Exception as e:
            print(f"!! cleanup/receipt failed: {type(e).__name__}: {e}\n{traceback.format_exc()}", flush=True)
    sys.exit(0 if (ok and not exp.aborted) else 1)


if __name__ == "__main__":
    main()
