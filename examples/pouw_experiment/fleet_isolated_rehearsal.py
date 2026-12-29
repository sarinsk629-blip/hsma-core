#!/usr/bin/env python3
"""
HSMA :: fleet_isolated_rehearsal.py - P18: the KERNEL-ISOLATED fleet rehearsal
(the external audit's finding on the three-process rehearsal: "All three
processes running on one physical host, using loopback addresses ... They do
not establish resilience against independent operators, different machines,
network partitions or adversarial infrastructure."). A second physical
machine is not available. This is the strongest fleet ONE Linux kernel can
express, and the receipt says exactly where that stops.

FOUR nodes + one external worker, every node in its own KERNEL isolation:

  * the launcher runs inside ONE outer user+net namespace
    (`unshare -Urn python3 ...`): its own network stack, uid 0 with full
    capabilities over that namespace only;
  * every node has a namespace HOLDER (`unshare -Urn -m sleep`) keeping a
    user + network + mount namespace alive across node restarts; the node
    binary is entered into the holder's network and mount namespaces
    (`nsenter -t <holder> -n -m`, CPU-pinned where the host allows);
  * every node has its OWN loopback (unreachable from any other stack), its
    OWN routing table and ONE veth end; the other veth end sits on a virtual
    bridge in the outer namespace, which is the ONLY path between nodes -
    so a link can be SEVERED (`ip link set ... down`) and DEGRADED
    (`tc qdisc ... netem`) from OUTSIDE the node's namespace;
  * every node's working directory is a PRIVATE tmpfs mounted over /tmp
    inside its mount namespace: keys and data never touch the host's /tmp.

  node A  10.0.0.2:32233  API 33233  recompute, strict+exact, SEED,   cpu 0
  node B  10.0.0.3:32234  API 33234  external-proof, strict+exact,   cpu 1
  node C  10.0.0.4:32235  API 33235  recompute, open, --queue-cap 1, unpinned
  node D  10.0.0.5:32236  API 33236  recompute, strict+exact,        unpinned
  worker  build/claim_worker, a separate binary in the OUTER namespace

The gates (each a named boolean in the receipt, honestly computed - a
failing gate is written as a failure, never blurred):
  I1  ISOLATION EVIDENCE: netns ids, interface lists, uid seen inside
  I2  PRIVATE STATE: private tmpfs per node, marker invisibility, distinct keys
  I3  PEERING ACROSS STACKS: B, C, D hold a TCP session from their own stack
      to the seed at 10.0.0.2 (log line + /proc/net/tcp inside the stack)
  I4  THE SPLIT on an isolated node (external proof, gemm=0/prove=0)
  I5  CROSS-NODE DOUBLE-COUNT, MEASURED (the same content to A and B)
  I6  PARTITION: B's link severed from outside, B unreachable, the child
      claim naming A's parent refused on B (UNKNOWN_PARENT), heal + re-dial
  I7  DEGRADED LINK: netem delay 50ms loss 10% on C's link, settlement time
  I8  CRASH + RESTART: D's process killed and restarted in the SAME
      namespaces and data dir; the same content re-submitted (measured)
  I9  THE PARSER ATTACK survives isolation (DEF-432 against B)
  I10 CLEANUP: zero survivors, no veth/bridge left in the outer namespace

HONEST SCOPE (in the receipt): ONE kernel - separate network stacks,
separate mount namespaces, separate keys and registries, real link-down
partitions and real netem impairment - but NOT a second physical machine
(shared kernel, shared RAM, shared scheduler). The node PROCESS runs as
uid 0 of the OUTER user namespace (joining the holder's user namespace via
`nsenter -U` is refused on this host), so a compromised node process would
still hold capabilities over the other nodes' links; the receipt records
the user-namespace inodes of the holder and of the node process
separately. The two-physical-machine run, cross-node once-only settlement
and the independent review remain open.

Usage (from the repo root; the script must run INSIDE the outer namespace):
  unshare -Urn python3 examples/pouw_experiment/fleet_isolated_rehearsal.py \
      --node-bin build/epoch_node --worker-bin build/claim_worker --repo .
"""
import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.request

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hsma_inference_settlement_experiment import (   # noqa: E402
    Node, mat_to_hex, hex_to_mat, independent_gemm_modp, build_model_full)
from p12_demand_experiment import model_cid_py, dataset_cid_py   # noqa: E402
from complete_model_v2 import content_cid_py                     # noqa: E402
from fleet_rehearsal import relu_hex                             # noqa: E402
import provenance  # CA-R404                                      # noqa: E402
from netns_fleet import NetnsFleet, IsolatedNode, readlink, pid_alive  # noqa: E402

N = 65
FULL = N ** 3
KEY_PATTERN = re.compile(r"hsma_[0-9a-f]{20,}")

# (name, ip, p2p port, explorer port, boot flags, cpu pin or None)
NODES = [
    ("A", "10.0.0.2", 32233, 33233, "--demand-policy strict --shape-law exact", 0),
    ("B", "10.0.0.3", 32234, 33234,
     "--demand-policy strict --shape-law exact --verify-mode external-proof --seed 10.0.0.2:32233", 1),
    ("C", "10.0.0.4", 32235, 33235,
     "--demand-policy open --shape-law exact --queue-cap 1 --seed 10.0.0.2:32233", None),
    ("D", "10.0.0.5", 32236, 33236,
     "--demand-policy strict --shape-law exact --seed 10.0.0.2:32233", None),
]
PARTITION_S = 40.0            # how long B's link stays severed (I6)
POST_HEAL_OBSERVE_S = 120.0   # how long the fleet is watched after the heal
NETEM_SPEC = "delay 50ms loss 10%"

CONNECT_CODE = (
    "import socket,sys\n"
    "s=socket.socket();s.settimeout(float(sys.argv[3]))\n"
    "try:\n"
    " s.connect((sys.argv[1],int(sys.argv[2])));print('CONNECTED')\n"
    "except Exception as e: print(type(e).__name__+': '+str(e))\n")
LISTENER_CODE = (
    "import socket,sys\n"
    "s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
    "s.bind(('127.0.0.1',int(sys.argv[1])));s.listen(1);s.settimeout(20)\n"
    "try:\n"
    " c,a=s.accept();print('ACCEPTED_FROM',a[0]);c.close()\n"
    "except Exception as e: print('LISTENER',type(e).__name__,str(e))\n")


def key_prefix(k):
    """only the sha256 prefix of a key is ever recorded (never the key)."""
    return hashlib.sha256(k.encode()).hexdigest()[:8]


def err_type(e):
    return f"{type(e).__name__}: {str(e)[:120]}"


class Experiment:
    def __init__(self, args):
        self.args = args
        self.t_start = time.time()
        self.repo = os.path.abspath(args.repo)
        here = os.path.dirname(os.path.abspath(__file__))
        self.scratch = args.scratch or os.path.join(
            os.path.dirname(self.repo), "scratch_fleet_isolated")
        self.receipt_path = args.receipt or os.path.join(
            here, "receipts", "receipt_fleet_isolated.json")
        self.node_bin = os.path.abspath(args.node_bin)
        self.worker_bin = os.path.abspath(args.worker_bin)
        for b, w in ((self.node_bin, "--node-bin"), (self.worker_bin, "--worker-bin")):
            if not (os.path.isfile(b) and os.access(b, os.X_OK)):
                raise SystemExit(f"FATAL: {w} binary not found or not executable: {b} "
                                 f"(this script never builds - pass the path)")
        try:
            outside_userns = os.readlink("/proc/self/ns/user") == os.readlink("/proc/1/ns/user")
        except OSError:
            outside_userns = False   # cannot compare (no access to init's namespaces): let ip link decide
        if outside_userns:
            raise SystemExit("FATAL: run this script INSIDE the outer namespace: "
                             "unshare -Urn python3 ... (see the module docstring)")
        shutil.rmtree(self.scratch, ignore_errors=True)
        os.makedirs(self.scratch, exist_ok=True)
        self.fleet = NetnsFleet(self.scratch)
        self.nodes = {}
        self.extra_procs = []
        self.clients = {}
        self.key_prefixes = {}
        self.apis = {}
        self.ev = {}            # per-gate measurements
        self.gates = {}         # I1..I10 booleans
        self.findings = []
        self.aborted = None
        self.steps = []
        self.cleanup = None

    # ------------------------------------------------------------ helpers
    def say(self, *a):
        print(*a, flush=True)

    def step(self, title):
        self.steps.append({"t_s": round(time.time() - self.t_start, 1), "title": title})
        self.say(f"== {title} ==")

    def log(self, name):
        return open(self.nodes[name].logpath, errors="replace").read()

    def log_offset(self, name):
        try:
            return os.path.getsize(self.nodes[name].logpath)
        except OSError:
            return 0

    def log_from(self, name, off):
        with open(self.nodes[name].logpath, errors="replace") as f:
            f.seek(off)
            return f.read()

    @staticmethod
    def grep_lines(text, needle):
        return [ln for ln in text.splitlines() if needle in ln]

    def wait_api(self, name, secs=60):
        t0 = time.time()
        while time.time() - t0 < secs:
            try:
                urllib.request.urlopen(
                    f"http://{self.nodes[name].ip}:{self.nodes[name].xport}/api",
                    timeout=3).read()
                return round(time.time() - t0, 1)
            except Exception:
                time.sleep(0.5)
        raise RuntimeError(f"node {name}: API never came up within {secs}s")

    def get(self, name, path, timeout=10):
        """GET on the node's explorer API from the OUTER namespace -> (status, json|error)."""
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
        """POST with the node's own key; the 10/min rate limit is respected by
        sleeping 30 s on a 429 (the existing fleet script's law). Returns
        (status, json-or-error, seconds)."""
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

    def settle(self, name, wid, timeout=300, poll_s=0.7, get_timeout=30):
        """Poll /result until DONE/FAILED. Returns (result, seconds, polls)."""
        t0 = time.time()
        polls = 0
        last_err = None
        while time.time() - t0 < timeout:
            polls += 1
            st, r = self.get(name, f"/result/{wid}", timeout=get_timeout)
            if st == 200 and isinstance(r, dict) and r.get("status") in ("DONE", "FAILED"):
                return r, round(time.time() - t0, 3), polls
            if st is None:
                last_err = r
            time.sleep(poll_s)
        return {"status": "TIMEOUT", "last_error": last_err}, round(time.time() - t0, 3), polls

    def credited(self, name, wid, result):
        """credited = the node's own log says this work id settled FULL MACs
        (the settlement witness) AND the result is verified DONE."""
        lines = re.findall(rf"\[useful\] claim work_id {wid} settled (\d+) MACs", self.log(name))
        macs = max((int(m) for m in lines), default=0)
        ok = (result.get("verified") is True and result.get("status") == "DONE")
        return {"verified_done": ok, "settled_macs": macs, "settle_lines": lines,
                "credited": bool(ok and macs == FULL)}

    def worker(self, tag, a_hex, b_hex):
        """run the external worker (a separate binary, in the OUTER namespace)."""
        fa = os.path.join(self.scratch, f"w_{tag}_a.hex")
        fb = os.path.join(self.scratch, f"w_{tag}_b.hex")
        fo = os.path.join(self.scratch, f"w_{tag}_claim.json")
        for p, hx in ((fa, a_hex), (fb, b_hex)):
            with open(p, "w") as f:
                f.write(hx)
        t0 = time.time()
        wr = subprocess.run([self.worker_bin, str(N), fa, fb, fo],
                            capture_output=True, text=True, timeout=600)
        if wr.returncode != 0:
            raise RuntimeError(f"worker {tag} failed rc={wr.returncode}: {wr.stderr[:300]}")
        with open(fo) as f:
            wj = json.load(f)
        info = {"worker_pid": wj["worker_pid"], "gemm_us": wj["gemm_us"], "prove_us": wj["prove_us"],
                "proof_wire_bytes": wj["proof_wire_bytes"], "wall_s": round(time.time() - t0, 3),
                "separate_process": wj["worker_pid"] != os.getpid()}
        return wj, info

    def stack_connect(self, name, ip, port, timeout=6.0):
        """connect() from INSIDE a node's network stack (nsenter --net only)."""
        r = self.fleet.ns(self.nodes[name], "python3", "-c", CONNECT_CODE, ip, str(port), str(timeout))
        return r.stdout.strip() or r.stderr.strip()[:200]

    def established_to_seed(self, name):
        """/proc/net/tcp INSIDE the node's stack: sockets to the seed's P2P port.
        The kernel prints the IPv4 address byte-reversed and the port in hex
        (10.0.0.2:32233 -> 0200000A:7DE9)."""
        seed_hex = "".join(f"{int(o):02X}" for o in reversed(NODES[0][1].split("."))) + f":{NODES[0][2]:04X}"
        raw = self.fleet.ns(self.nodes[name], "cat", "/proc/net/tcp").stdout
        out = []
        for ln in raw.splitlines()[1:]:
            f = ln.split()
            if len(f) > 3 and f[2] == seed_hex:
                out.append({"local": f[1], "remote": f[2], "state": f[3], "established": f[3] == "01"})
        return out

    def mirror(self, a_int, b_hex, result_hex):
        c_mat = hex_to_mat(result_hex, N)
        cref = independent_gemm_modp(a_int, hex_to_mat(b_hex, N), N)
        return sum(1 for i in range(N) for j in range(N) if c_mat[i][j] == cref[i][j])

    def node_logs(self):
        paths = {nd.logpath for nd in self.nodes.values()}
        for nd in self.nodes.values():
            paths.add(os.path.join(self.scratch, f"node_{nd.name}.restart.log"))
        return sorted(p for p in paths if os.path.exists(p))

    def check_logs_for_keys(self):
        """the API-key leak law: no node log may contain a key pattern."""
        return [p for p in self.node_logs() if KEY_PATTERN.search(open(p, errors="replace").read())]

    # ------------------------------------------------------------ the run
    def boot(self):
        self.step("[1] outer namespace + bridge + four namespace-isolated nodes (seed first)")
        self.fleet.outer_up()
        self.fleet.create_bridge()
        self.ev["outer"] = {"netns_id": self.fleet.outer_netns, "userns": self.fleet.outer_userns,
                            "loopback_up": self.fleet.outer_lo_up,
                            "bridge": self.fleet.bridge, "bridge_cidr": self.fleet.bridge_cidr,
                            "outer_links_after_bridge": self.fleet.outer_links()}
        for (name, ip, port, xport, flags, cpu) in NODES:
            self.nodes[name] = self.fleet.add_node(IsolatedNode(name, ip, port, xport, flags, cpu))
        boot_times = {}
        for name in ("A", "B", "C", "D"):
            self.fleet.start_node(self.nodes[name], self.node_bin)
            boot_times[name] = self.wait_api(name)
            self.say(f"   node {name}: holder pid {self.nodes[name].holder.pid} node pid "
                     f"{self.nodes[name].proc.pid} api up after {boot_times[name]}s")
        self.ev["boot"] = {"order": ["A", "B", "C", "D"], "api_up_after_s": boot_times}
        for name in ("A", "B", "C", "D"):
            st, j = self.get(name, "/api")
            self.apis[name] = j if st == 200 else {"error": j}
            self.clients[name] = Node(f"http://{self.nodes[name].ip}:{self.nodes[name].xport}")
        time.sleep(2)

    def gate_i1(self):
        self.step("[I1] isolation evidence (collected from inside every namespace)")
        ev = {}
        for name in ("A", "B", "C", "D"):
            ev[name] = self.fleet.isolation_evidence(self.nodes[name])
            e = ev[name]
            self.say(f"   {name}: netns {e['netns_id']} ifaces {e['interfaces']} uid {e['uid_seen_inside']} "
                     f"holder userns {e['holder_userns']} node-process userns {e.get('node_process_userns')} "
                     f"tmpfs {e.get('tmp_device')} cpus {e.get('node_cpu_allowed_list')}")
        ids = [ev[n]["netns_id"] for n in ev]
        distinct = len(set(ids)) == 4 and self.fleet.outer_netns not in ids
        ifaces_ok = all(ev[n]["interfaces"] == sorted(["lo", self.nodes[n].veth]) for n in ev)
        uid_ok = all(ev[n]["uid_seen_inside"] == "0" for n in ev)
        holder_userns_distinct = len({ev[n]["holder_userns"] for n in ev} | {self.fleet.outer_userns}) == 5
        mntns_distinct = len({ev[n]["holder_mntns"] for n in ev}) == 4
        # the node PROCESS sits in the holder's network + mount namespaces (read from outside)
        proc_in_ns = all(ev[n].get("node_process_netns") == ev[n]["netns_id"]
                         and ev[n].get("node_process_mntns") == ev[n]["holder_mntns"] for n in ev)
        # own loopback: a listener on A's 127.0.0.1 is reachable ONLY from A's own stack
        A = self.nodes["A"]
        port = 32341
        lst = subprocess.Popen(["nsenter", "--target", str(A.holder.pid), "--net", "--",
                                "python3", "-c", LISTENER_CODE, str(port)],
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True)
        self.extra_procs.append(lst)
        time.sleep(1.0)
        lo = {}
        s = socket.socket()
        s.settimeout(3.0)
        try:
            s.connect(("127.0.0.1", port))
            lo["from_outer"] = "CONNECTED"
        except Exception as e:
            lo["from_outer"] = err_type(e)
        finally:
            s.close()
        lo["from_B_stack"] = self.stack_connect("B", "127.0.0.1", port, timeout=3.0)
        lo["from_A_stack"] = self.stack_connect("A", "127.0.0.1", port, timeout=5.0)
        try:
            out, _ = lst.communicate(timeout=25)
        except subprocess.TimeoutExpired:
            lst.kill()
            out = "LISTENER TIMEOUT"
        lo["listener"] = (out or "").strip()
        lo_ok = (lo["from_A_stack"] == "CONNECTED" and "ACCEPTED_FROM 127.0.0.1" in lo["listener"]
                 and "ConnectionRefusedError" in lo["from_outer"]
                 and "ConnectionRefusedError" in lo["from_B_stack"])
        self.ev["I1"] = {"nodes": ev, "netns_ids": ids, "outer_netns_id": self.fleet.outer_netns,
                         "all_netns_distinct": distinct,
                         "interfaces_exactly_lo_and_own_veth": ifaces_ok,
                         "uid_inside_all_zero": uid_ok,
                         "holder_userns_all_distinct": holder_userns_distinct,
                         "mount_namespaces_distinct": mntns_distinct,
                         "node_process_in_holder_net_and_mount_ns": proc_in_ns,
                         "loopback_privacy": lo, "loopback_private": lo_ok}
        self.gates["I1"] = bool(distinct and ifaces_ok and uid_ok and holder_userns_distinct
                                and mntns_distinct and proc_in_ns and lo_ok)
        self.say(f"   netns distinct={distinct} ifaces={ifaces_ok} uid={uid_ok} loopback private={lo_ok}")

    def gate_i2(self):
        self.step("[I2] private state: private tmpfs, marker invisibility, distinct keys")
        names = ("A", "B", "C", "D")
        marker = self.fleet.tmp_marker_probe(self.nodes["A"], [self.nodes[n] for n in ("B", "C", "D")])
        tmpfs_ok = all(self.ev["I1"]["nodes"][n]["tmp_is_private_tmpfs"] for n in names)
        dev_ids = [self.ev["I1"]["nodes"][n].get("tmp_device") for n in names]
        marker_ok = (marker["visible_in"]["A"] is True
                     and all(marker["visible_in"][n] is False for n in ("B", "C", "D"))
                     and marker["visible_in"]["OUTER"] is False)
        keys = {}
        for n in names:
            st, j = self.get(n, "/api_key")
            if st != 200 or not isinstance(j, dict) or "api_key" not in j:
                raise RuntimeError(f"node {n}: /api_key failed: {st} {j}")
            keys[n] = j["api_key"]
            self.key_prefixes[n] = key_prefix(keys[n])
            self.clients[n].key = keys[n]
        keys_distinct = (len(set(keys.values())) == 4
                         and all(KEY_PATTERN.fullmatch(k) for k in keys.values()))
        # a key is an identity on ITS node only: A's key must be refused by B and vice versa
        cross = {}
        for src, dst in (("A", "B"), ("B", "A")):
            nd = Node(f"http://{self.nodes[dst].ip}:{self.nodes[dst].xport}")
            nd.key = keys[src]
            st, raw = nd.post_raw("/register_dataset",
                                  json.dumps({"n": N, "batches": ["00" * (N * N * 32)]}), timeout=30)
            cross[f"{src}_key_on_{dst}"] = {"http": st, "body": raw[:120]}
        cross_ok = all(v["http"] == 401 for v in cross.values())
        # api_keys.txt (each node's own key store) lives on its PRIVATE tmpfs
        stores = {}
        for n in names:
            r = self.fleet.ns(self.nodes[n], "sh", "-c",
                              f"cd {shlex.quote(self.nodes[n].datadir)} && wc -l < api_keys.txt",
                              mount_ns=True)
            stores[n] = r.stdout.strip()
        self.ev["I2"] = {"tmpfs_private_per_node": tmpfs_ok, "tmpfs_device_ids": dev_ids,
                         "marker": marker, "marker_invisible_outside_A": marker_ok,
                         "api_key_sha256_prefix": dict(self.key_prefixes), "keys_distinct": keys_distinct,
                         "cross_node_key_probe": cross, "keys_refused_across_nodes": cross_ok,
                         "api_keys_txt_lines_per_node": stores,
                         "note": "only the sha256 prefix (8 hex) of each key is recorded; keys are never stored"}
        self.gates["I2"] = bool(tmpfs_ok and marker_ok and keys_distinct and cross_ok
                                and len(set(dev_ids)) == 4)
        self.say(f"   tmpfs private={tmpfs_ok} marker invisible outside A={marker_ok} "
                 f"keys distinct={keys_distinct} cross-node keys refused={cross_ok}")

    def gate_i3(self):
        self.step("[I3] peering across stacks: B, C, D -> the seed at 10.0.0.2")
        peers = ("B", "C", "D")
        lines = {}
        deadline = time.time() + 60
        while time.time() < deadline:
            for n in peers:
                if n in lines:
                    continue
                hits = [ln for ln in self.log(n).splitlines()
                        if "connected to seed" in ln or "reconnected to seed" in ln]
                if hits:
                    lines[n] = hits[0]
            if all(n in lines for n in peers):
                break
            time.sleep(1.0)
        seed_addr = {n: self.grep_lines(self.log(n), "[seed] ")[:1] for n in peers}
        tcp = {n: self.established_to_seed(n) for n in peers}
        seed_accepts = self.grep_lines(self.log("A"), "[peer] new connection")
        seed_joined = self.grep_lines(self.log("A"), "peer JOINED")
        st, api_a = self.get("A", "/api")
        established = {n: any(x["established"] for x in tcp[n]) for n in peers}
        self.ev["I3"] = {"peer_log_line": lines, "seed_address_line": seed_addr,
                         "established_tcp_to_seed_inside_stack": tcp,
                         "established": established,
                         "seed_accept_lines": seed_accepts, "seed_joined_lines": seed_joined,
                         "seed_peers_api": (api_a or {}).get("peers") if st == 200 else None}
        ok = (all(n in lines for n in peers) and all(established.values())
              and self.ev["I3"]["seed_peers_api"] == 3)
        self.gates["I3"] = bool(ok)
        self.say(f"   peers connected: {sorted(lines)} established={established} "
                 f"seed peers={self.ev['I3']['seed_peers_api']} ok={ok}")

    def workload(self):
        """the trained first layer (ONE training law, imported) and three real batches."""
        self.step("[W] the workload: the trained layer (imported law) + three real digit batches")
        (W1q, _, _, _, Xte65, _, _) = build_model_full()
        a_int = W1q[:N, :N].astype(np.int64)
        a_hex = mat_to_hex(a_int)
        batches = {}
        for tag, sl in (("b0", slice(0, N)), ("b1", slice(N, 2 * N)), ("b2", slice(2 * N, 3 * N))):
            batches[tag] = mat_to_hex(Xte65[sl].T)
        self.wl = {"a_int": a_int, "a_hex": a_hex, "araw": bytes.fromhex(a_hex), "batches": batches}
        self.say(f"   a: {len(a_hex) // 2} B, batches b0/b1/b2: {len(batches['b0']) // 2} B each")

    def gate_i4_i5(self):
        self.step("[I4/I5] the split on isolated node B; the SAME content on A (double-count, measured)")
        wl = self.wl
        b0 = wl["batches"]["b0"]
        ic = hashlib.sha256(wl["araw"] + bytes.fromhex(b0)).hexdigest()
        # --- B: register, worker, external-proof claim
        st, rj, _ = self.rpost("B", "/register_model", {"n": N, "weights": wl["a_hex"]}, what="model")
        mcid_b = rj.get("model_cid")
        if mcid_b != model_cid_py(N, wl["araw"]):
            raise RuntimeError(f"model mirror mismatch on B: {mcid_b}")
        st, rj, _ = self.rpost("B", "/register_dataset", {"n": N, "batches": [b0]}, what="dataset b0")
        dcid_b0 = rj.get("dataset_cid")
        wj, winfo = self.worker("B_b0", wl["a_hex"], b0)
        body_b = {"n": N, "a": wl["a_hex"], "b": b0, "c": wj["c"], "proof": wj["proof"],
                  "model_cid": mcid_b, "dataset_cid": dcid_b0, "batch_index": 0}
        st_b, rj_b, _ = self.rpost("B", "/submit_gemm", body_b, what="split claim")
        wid_b = rj_b.get("work_id")
        res_b, t_b, _ = self.settle("B", wid_b)
        pm = (self.get("B", "/verifier")[1] or {}).get("proof_metrics", {})
        mirror = self.mirror(wl["a_int"], b0, res_b["result"]) if res_b.get("verified") else 0
        cred_b = self.credited("B", wid_b, res_b)
        self.say(f"   B split claim -> HTTP {st_b} work_id {wid_b} verified={res_b.get('verified')} "
                 f"mirror={mirror}/{N * N} gemm={pm.get('gemm_ms')}ms prove={pm.get('prove_ms')}ms "
                 f"verify={pm.get('verify_ms')}ms settled in {t_b}s credited={cred_b['credited']}")
        # --- A: the SAME (n, a, b) bytes, recompute mode, separate registry
        st, rj, _ = self.rpost("A", "/register_model", {"n": N, "weights": wl["a_hex"]}, what="model")
        self.mcid_a = rj.get("model_cid")
        st, rj, _ = self.rpost("A", "/register_dataset", {"n": N, "batches": [b0]}, what="dataset b0")
        dcid_a0 = rj.get("dataset_cid")
        body_a = {"n": N, "a": wl["a_hex"], "b": b0,
                  "model_cid": self.mcid_a, "dataset_cid": dcid_a0, "batch_index": 0}
        st_a, rj_a, _ = self.rpost("A", "/submit_gemm", body_a, what="same content")
        wid_a = rj_a.get("work_id")
        res_a, t_a, _ = self.settle("A", wid_a)
        cred_a = self.credited("A", wid_a, res_a)
        self.say(f"   A same content -> HTTP {st_a} work_id {wid_a} verified={res_a.get('verified')} "
                 f"settled in {t_a}s credited={cred_a['credited']}")
        self.mcid_b = mcid_b
        self.ev["I4"] = {"B": {"work_id": wid_b, "http": st_b, "verified": res_b.get("verified"),
                               "status": res_b.get("status"), "mirror": f"{mirror}/{N * N}",
                               "proof_metrics": pm, "settle_s": t_b, "credit": cred_b, "worker": winfo},
                         "verify_mode": (self.apis.get("B") or {}).get("verify_mode")}
        self.gates["I4"] = bool(res_b.get("verified") is True and res_b.get("status") == "DONE"
                                and mirror == N * N and pm.get("gemm_ms") == 0 and pm.get("prove_ms") == 0
                                and self.ev["I4"]["verify_mode"] == "external-proof")
        performed = (st_b is not None and st_a is not None and res_b.get("status") != "TIMEOUT"
                     and res_a.get("status") != "TIMEOUT")
        double = bool(cred_b["credited"] and cred_a["credited"])
        self.ev["I5"] = {"content_commitment_sha256_a_plus_b": ic,
                         "A": {"http": st_a, "work_id": wid_a, "credited": cred_a["credited"],
                               "settled_macs": cred_a["settled_macs"],
                               "commitment_echo": rj_a.get("commitment")},
                         "B": {"http": st_b, "work_id": wid_b, "credited": cred_b["credited"],
                               "settled_macs": cred_b["settled_macs"],
                               "commitment_echo": rj_b.get("commitment")},
                         "double_count_observed": double,
                         "performed": performed,
                         "outcome": ("the SAME (n, a, b) content was credited FULL credit on BOTH nodes: "
                                     "the node-local settled-content registries cannot see each other "
                                     "(T3, live and unblurred)" if double else
                                     "the same content was NOT credited on both nodes (see per-node credit)")}
        # I5 passes when the measurement was PERFORMED and RECORDED; the
        # outcome (double-count true/false) is stated in words, never forced
        self.gates["I5"] = bool(performed)
        self.say(f"   double-count observed: {double}")
        if double:
            self.findings.append(
                "I5 double-count: the SAME (n, a, b) content was credited FULL credit (" + str(FULL) +
                " MACs) on A AND on B - the settled-content registries are node-local and cannot see "
                "each other (the known T3 open problem, now measured across two kernel-isolated stacks).")

    def gate_i6(self):
        self.step(f"[I6] partition: sever B's link for {PARTITION_S:.0f}s from OUTSIDE its namespace")
        B, A = self.nodes["B"], self.nodes["A"]
        b1, b2 = self.wl["batches"]["b1"], self.wl["batches"]["b2"]
        # (1) the parent exists ONLY on A: a distinct batch (b2) settles on A alone
        st, rj, _ = self.rpost("A", "/register_dataset", {"n": N, "batches": [b2]},
                               what="dataset b2 (parent)")
        dcid_a2 = rj.get("dataset_cid")
        st_p, rj_p, _ = self.rpost("A", "/submit_gemm",
                                   {"n": N, "a": self.wl["a_hex"], "b": b2,
                                    "model_cid": self.mcid_a, "dataset_cid": dcid_a2, "batch_index": 0},
                                   what="parent b2 on A")
        wid_p = rj_p.get("work_id")
        res_p, t_p, _ = self.settle("A", wid_p)
        parent_ok = res_p.get("verified") is True
        parent_cid = content_cid_py(N, hashlib.sha256(self.wl["araw"] + bytes.fromhex(b2)).digest())
        self.say(f"   parent settled ONLY on A: {parent_ok} (work_id {wid_p}, {t_p}s)")
        # (2) the child: relu(parent's verified result) x b1, proven by the external worker
        child_a = relu_hex(res_p["result"]) if parent_ok else ""
        wj, winfo = self.worker("child", child_a, b1)
        st, rj, _ = self.rpost("B", "/register_model", {"n": N, "weights": child_a}, what="child model")
        mcid_cb = rj.get("model_cid")
        st, rj, _ = self.rpost("B", "/register_dataset", {"n": N, "batches": [b1]}, what="child dataset b1")
        dcid_cb = rj.get("dataset_cid")
        child_body_b = {"n": N, "a": child_a, "b": b1, "c": wj["c"], "proof": wj["proof"],
                        "model_cid": mcid_cb, "dataset_cid": dcid_cb, "batch_index": 0,
                        "chain_a_parent": parent_cid, "chain_a_op": "relu"}
        # (3) SEVER B's link from the outer namespace
        off_b, off_a = self.log_offset("B"), self.log_offset("A")
        st_a0, api_a0 = self.get("A", "/api")
        st_b0, api_b0 = self.get("B", "/api")
        baseline_a = (api_a0 or {}).get("peers") if st_a0 == 200 else None
        baseline_b = (api_b0 or {}).get("peers") if st_b0 == 200 else None
        t_sev = time.time()
        self.fleet.sever(B)
        after_sever = {"inner_link": self.fleet.inner_link(B).split("\\")[0],
                       "inner_routes": self.fleet.inner_routes(B),
                       "outer_link": self.fleet.outer_link(B).split("\\")[0]}
        probes = []
        while time.time() - t_sev < PARTITION_S - 14.0:
            t0 = time.time()
            st, e = self.get("B", "/api", timeout=4.0)
            probes.append({"t_after_sever_s": round(t0 - t_sev, 1), "status": st,
                           "error": None if st is not None else e,
                           "took_s": round(time.time() - t0, 1)})
            time.sleep(2.0)
        cross = {"from_A_stack_to_B_api": self.stack_connect("A", B.ip, B.xport, timeout=5.0),
                 "from_B_stack_to_seed_p2p": self.stack_connect("B", A.ip, A.port, timeout=5.0)}
        st, api_a_during = self.get("A", "/api")
        peers_a_during = (api_a_during or {}).get("peers") if st == 200 else None
        while time.time() - t_sev < PARTITION_S:
            time.sleep(0.25)
        partition_s = round(time.time() - t_sev, 1)
        unreachable_ok = bool(probes) and all(p["status"] is None for p in probes)
        b_noticed_before_heal = "[committee] peer LEFT" in self.log_from("B", off_b)
        a_noticed_before_heal = "peer LEFT" in self.log_from("A", off_a)
        self.say(f"   severed for {partition_s}s: {len(probes)} outer->B probes, all failed={unreachable_ok} "
                 f"(last: {probes[-1]['error'] if probes else None}); B noticed the dead seed before "
                 f"the heal={b_noticed_before_heal}, seed noticed={a_noticed_before_heal}")
        # (4) HEAL and watch both stacks
        t_heal = time.time()
        self.fleet.heal(B)
        after_heal = {"inner_link": self.fleet.inner_link(B).split("\\")[0]}
        pats_b = {"peer_LEFT": "[committee] peer LEFT",
                  "reconnect_attempt": "[reconnect] no peers",
                  "reconnected_to_seed": "reconnected to seed"}
        pats_a = {"rate_exceeded_ban": "rate exceeded",
                  "banned_refused": "banned peer connection refused",
                  "peer_JOINED": "peer JOINED",
                  "peer_LEFT": "peer LEFT"}
        seen = {"B": {}, "A": {}}
        timeline = []
        peers_a, peers_b = [], []
        restored_since = None
        while time.time() - t_heal < POST_HEAL_OBSERVE_S:
            txt_b, txt_a = self.log_from("B", off_b), self.log_from("A", off_a)
            for k, p in pats_b.items():
                if k not in seen["B"] and p in txt_b:
                    seen["B"][k] = round(time.time() - t_heal, 1)
                    timeline.append({"t_after_heal_s": seen["B"][k], "node": "B", "event": k,
                                     "count_so_far": txt_b.count(p)})
            for k, p in pats_a.items():
                if k not in seen["A"] and p in txt_a:
                    seen["A"][k] = round(time.time() - t_heal, 1)
                    timeline.append({"t_after_heal_s": seen["A"][k], "node": "A", "event": k,
                                     "count_so_far": txt_a.count(p)})
            t_now = round(time.time() - t_heal, 1)
            st, aa = self.get("A", "/api", timeout=5)
            if st == 200 and isinstance(aa, dict):
                peers_a.append({"t_after_heal_s": t_now, "peers": aa.get("peers")})
            st, bb = self.get("B", "/api", timeout=5)
            if st == 200 and isinstance(bb, dict):
                peers_b.append({"t_after_heal_s": t_now, "peers": bb.get("peers")})
            pa = peers_a[-1]["peers"] if peers_a else None
            pb = peers_b[-1]["peers"] if peers_b else None
            if pa is not None and pb is not None and pa == baseline_a and pb == baseline_b:
                if restored_since is None:
                    restored_since = time.time()
                elif time.time() - restored_since >= 10.0:
                    break
            else:
                restored_since = None
            time.sleep(2.0)
        observed_s = round(time.time() - t_heal, 1)
        restored = bool(restored_since is not None and time.time() - restored_since >= 10.0)
        txt_b, txt_a = self.log_from("B", off_b), self.log_from("A", off_a)
        lines = {"B": {"reconnect": [ln for ln in txt_b.splitlines() if "[reconnect]" in ln],
                       "peer_LEFT": [ln for ln in txt_b.splitlines() if "peer LEFT" in ln]},
                 "A": {"ban": [ln for ln in txt_a.splitlines() if "rate exceeded" in ln or "banned peer" in ln],
                       "joined_left": [ln for ln in txt_a.splitlines()
                                       if "peer JOINED" in ln or "peer LEFT" in ln]}}
        redial = "reconnected_to_seed" in seen["B"]
        self.say(f"   healed after {partition_s}s; watched {observed_s}s: B re-dialed={redial} "
                 f"peering restored={restored} (A peers {baseline_a}->{peers_a[-1]['peers'] if peers_a else None}, "
                 f"B peers {baseline_b}->{peers_b[-1]['peers'] if peers_b else None})")
        # (5) the child edge on B AFTER the heal (B was unreachable while severed)
        sub = {"submitted": "after the heal (B's API was unreachable while severed)" if unreachable_ok else "during/after"}
        st = None
        for _ in range(30):
            st, e = self.get("B", "/api", timeout=5)
            if st == 200:
                break
            time.sleep(1.0)
        if st == 200:
            st6, rj6, _ = self.rpost("B", "/submit_gemm", child_body_b, what="child edge on B")
            sub.update({"http": st6, "error": rj6.get("error"), "work_id": rj6.get("work_id")})
            if rj6.get("work_id"):
                r6, t6, _ = self.settle("B", rj6["work_id"])
                sub.update({"verified": r6.get("verified"), "status": r6.get("status")})
        else:
            sub.update({"http": None, "error": f"B unreachable after the heal: {e}"})
        unknown_parent = (sub.get("http") == 400 and "UNKNOWN_PARENT" in (sub.get("error") or ""))
        self.say(f"   child edge (parent committed on A) on B -> HTTP {sub.get('http')} {sub.get('error')}")
        # (6) the SAME edge on A - the registry that HOLDS the parent (the control)
        ctl = {}
        if parent_ok:
            st, rj, _ = self.rpost("A", "/register_model", {"n": N, "weights": child_a}, what="child model on A")
            mcid_ca = rj.get("model_cid")
            st, rj, _ = self.rpost("A", "/register_dataset", {"n": N, "batches": [b1]}, what="child b1 on A")
            dcid_ca = rj.get("dataset_cid")
            st6b, rj6b, _ = self.rpost("A", "/submit_gemm",
                                       {"n": N, "a": child_a, "b": b1, "model_cid": mcid_ca,
                                        "dataset_cid": dcid_ca, "batch_index": 0,
                                        "chain_a_parent": parent_cid, "chain_a_op": "relu"},
                                       what="child edge on A (control)")
            ctl = {"http": st6b, "work_id": rj6b.get("work_id"), "error": rj6b.get("error")}
            if rj6b.get("work_id"):
                r, t, _ = self.settle("A", rj6b["work_id"])
                ctl.update({"verified": r.get("verified"), "settle_s": t})
            self.say(f"   the SAME edge on A (holds the parent) -> HTTP {ctl.get('http')} verified={ctl.get('verified')}")
        self.ev["I6"] = {"parent_on_A": {"work_id": wid_p, "verified": parent_ok, "settle_s": t_p,
                                         "parent_cid": parent_cid, "batch": "b2 (never submitted to B)"},
                         "child": {"worker": winfo, "chain_a_op": "relu"},
                         "partition": {"severed_for_s": partition_s,
                                       "how": f"ip link set {B.veth_outer} down (outer namespace); "
                                              f"the node's own end {B.veth} loses carrier",
                                       "state_after_sever": after_sever, "state_after_heal": after_heal,
                                       "outer_to_B_api_probes": probes, "B_api_unreachable": unreachable_ok,
                                       "cross_stack_probes_during_partition": cross,
                                       "seed_peers_before": baseline_a, "B_peers_before": baseline_b,
                                       "seed_peers_during": peers_a_during,
                                       "B_logged_peer_LEFT_before_heal": b_noticed_before_heal,
                                       "seed_logged_peer_LEFT_before_heal": a_noticed_before_heal},
                         "child_edge_on_B": sub, "unknown_parent_on_B": unknown_parent,
                         "child_edge_on_A_control": ctl,
                         "post_heal": {"observed_s": observed_s,
                                       "events_first_seen_after_heal_s": seen, "timeline": timeline,
                                       "seed_peers_over_time": peers_a, "B_peers_over_time": peers_b,
                                       "peering_restored": restored,
                                       "lines": lines, "B_redialed_seed": redial}}
        self.gates["I6"] = bool(unreachable_ok and unknown_parent and redial)
        if "rate_exceeded_ban" in seen["A"]:
            self.findings.append(
                f"I6 partition recovery: during the {partition_s:.0f}s sever the node process on B "
                + ("HAD" if b_noticed_before_heal else "had NOT")
                + " logged 'peer LEFT' before the heal (the seed: "
                + ("had" if a_noticed_before_heal else "had not")
                + "); at the heal B's queued messages reached the seed as a burst, the seed's per-peer "
                "rate limiter (PEER_MSGS_PER_SEC=20, PEER_BAN_SECS=60, peersec.hpp) banned 10.0.0.3 and "
                "closed the session, and B's 'reconnected to seed' line was written while the seed was "
                "still refusing the banned address. See I6.post_heal.timeline.")
        if not restored:
            self.findings.append(
                "I6 post-heal: peering between the seed and B was NOT restored within the "
                f"{observed_s:.0f}s observation after the link healed - see I6.post_heal.")
        else:
            # the first sample AFTER the last deviation from the baseline
            bad = ([p["t_after_heal_s"] for p in peers_a if p["peers"] != baseline_a]
                   + [p["t_after_heal_s"] for p in peers_b if p["peers"] != baseline_b])
            last_bad = max(bad) if bad else None
            good = [p["t_after_heal_s"] for p in peers_a
                    if (last_bad is None or p["t_after_heal_s"] > last_bad) and p["peers"] == baseline_a]
            restored_t = good[0] if good else None
            self.ev["I6"]["post_heal"]["peering_restored_after_heal_s"] = restored_t
            self.ev["I6"]["post_heal"]["last_deviation_after_heal_s"] = last_bad
            self.findings.append(
                f"I6 post-heal: peering between the seed and B was restored {restored_t}s after the heal "
                f"and stayed at the baseline ({baseline_a} peers on the seed, {baseline_b} on B) for the "
                f"10s check; the last deviation from the baseline was at {last_bad}s (seed peers "
                f"{sorted({p['peers'] for p in peers_a})}, B peers {sorted({p['peers'] for p in peers_b})}).")

    def gate_i7(self):
        self.step(f"[I7] degraded link: netem {NETEM_SPEC} on C's link (both ends), then clean")
        C = self.nodes["C"]
        timings = {}
        for label, impaired, tag in (("netem", True, "b0"), ("clean", False, "b1")):
            if impaired:
                self.fleet.netem_add(C, NETEM_SPEC)
            qdisc = {"outer_end": self.fleet.outer_qdisc(C), "node_end": self.fleet.inner_qdisc(C)}
            b = self.wl["batches"][tag]
            t0 = time.time()
            st, rj, dt = self.rpost("C", "/submit_gemm", {"n": N, "a": self.wl["a_hex"], "b": b},
                                    what=f"{label} claim", timeout=180)
            wid = rj.get("work_id")
            if not wid:
                timings[label] = {"http": st, "error": rj.get("error"), "qdisc": qdisc}
                if impaired:
                    self.fleet.netem_del(C)
                continue
            res, t_poll, polls = self.settle("C", wid, timeout=180, poll_s=0.25, get_timeout=30)
            total = round(time.time() - t0, 3)
            cred = self.credited("C", wid, res)
            timings[label] = {"http": st, "work_id": wid, "submit_s": dt, "poll_s": t_poll,
                              "submit_to_settled_s": total, "result_polls": polls,
                              "status": res.get("status"), "verified": res.get("verified"),
                              "settled_macs": cred["settled_macs"], "qdisc": qdisc,
                              "batch": tag, "poll_interval_s": 0.25}
            self.say(f"   {label}: HTTP {st} submit {dt}s, submit->settled {total}s verified={res.get('verified')}")
            if impaired:
                self.fleet.netem_del(C)
        timings["netem_removed_after"] = {"outer_end": self.fleet.outer_qdisc(C),
                                          "node_end": self.fleet.inner_qdisc(C)}
        both = all(k in timings and timings[k].get("verified") is True for k in ("netem", "clean"))
        if both:
            timings["ratio_netem_over_clean"] = round(
                timings["netem"]["submit_to_settled_s"] / max(timings["clean"]["submit_to_settled_s"], 1e-6), 2)
        self.ev["I7"] = timings
        self.gates["I7"] = bool(both)

    def gate_i8(self):
        self.step("[I8] crash + restart: kill D's node PROCESS, restart in the SAME namespaces and data dir")
        D = self.nodes["D"]
        b0 = self.wl["batches"]["b0"]
        st, rj, _ = self.rpost("D", "/register_model", {"n": N, "weights": self.wl["a_hex"]}, what="model")
        mcid = rj.get("model_cid")
        st, rj, _ = self.rpost("D", "/register_dataset", {"n": N, "batches": [b0]}, what="dataset b0")
        dcid = rj.get("dataset_cid")
        body = {"n": N, "a": self.wl["a_hex"], "b": b0, "model_cid": mcid, "dataset_cid": dcid, "batch_index": 0}
        st1, rj1, _ = self.rpost("D", "/submit_gemm", body, what="first claim")
        wid1 = rj1.get("work_id")
        res1, t1, _ = self.settle("D", wid1)
        cred1 = self.credited("D", wid1, res1)
        old_pid = D.proc.pid
        old_netns = readlink(f"/proc/{old_pid}/ns/net")
        old_mntns = readlink(f"/proc/{old_pid}/ns/mnt")
        old_key = self.clients["D"].key
        off_a = self.log_offset("A")
        restart_log = os.path.join(self.scratch, "node_D.restart.log")
        killed = self.fleet.stop_node(D)          # SIGTERM to the node process ONLY
        holder_alive = pid_alive(D.holder.pid)
        holder_netns_after_kill = readlink(f"/proc/{D.holder.pid}/ns/net")
        D.logpath = restart_log                    # the restarted node logs to its own file
        self.fleet.start_node(D, self.node_bin)
        api_after = self.wait_api("D")
        new_pid = D.proc.pid
        new_netns, new_mntns = readlink(f"/proc/{new_pid}/ns/net"), readlink(f"/proc/{new_pid}/ns/mnt")
        same_ns = (new_netns == old_netns == holder_netns_after_kill and new_mntns == old_mntns
                   and holder_alive and new_pid != old_pid)
        st, j = self.get("D", "/api_key")
        new_key = j.get("api_key") if isinstance(j, dict) else None
        self.key_prefixes["D_after_restart"] = key_prefix(new_key) if new_key else None
        self.clients["D"].key = new_key
        # the OLD key (persisted in api_keys.txt on the private tmpfs) is tried first
        nd_old = Node(f"http://{D.ip}:{D.xport}")
        nd_old.key = old_key
        st_old, raw_old = nd_old.post_raw("/register_dataset", json.dumps({"n": N, "batches": [b0]}), timeout=30)
        old_key_valid = st_old != 401
        st, rj, _ = self.rpost("D", "/register_model", {"n": N, "weights": self.wl["a_hex"]}, what="re-register model")
        self.say(f"   D restarted: pid {old_pid} -> {new_pid}, same netns={new_netns == old_netns}, "
                 f"api up after {api_after}s, old key valid={old_key_valid}")
        st2, rj2, _ = self.rpost("D", "/submit_gemm", body, what="re-submit same content",
                                 key=(old_key if old_key_valid else None))
        wid2 = rj2.get("work_id")
        res2, t2, polls2 = (None, None, None)
        cred2 = {"credited": None}
        if wid2:
            res2, t2, polls2 = self.settle("D", wid2)
            cred2 = self.credited("D", wid2, res2)
        again = bool(cred2.get("credited"))
        time.sleep(2.0)
        rtxt = open(restart_log, errors="replace").read()
        repeer = [ln for ln in rtxt.splitlines() if "connected to seed" in ln]
        seed_txt = self.log_from("A", off_a)
        seed_events = [("JOINED" if "peer JOINED" in ln else "LEFT")
                       for ln in seed_txt.splitlines() if "peer JOINED" in ln or "peer LEFT" in ln]
        seed_side = {"seed_events_in_order_after_kill": seed_events,
                     "last_event": seed_events[-1] if seed_events else None,
                     "lines": [ln for ln in seed_txt.splitlines() if "peer JOINED" in ln or "peer LEFT" in ln]}
        d_left = [ln for ln in rtxt.splitlines() if "peer LEFT" in ln]
        seed_kept = bool(seed_events) and seed_events[-1] == "JOINED"
        st, api_a = self.get("A", "/api")
        self.say(f"   seed-side events after the kill: {seed_events}; D-side LEFT lines: {len(d_left)}; "
                 f"seed peers now: {(api_a or {}).get('peers') if st == 200 else None}")
        self.say(f"   re-submit of the SAME content -> HTTP {st2} {rj2.get('error') or ''} "
                 f"credited again={again}; D re-peered={bool(repeer)}")
        if wid2 and again:
            outcome = ("the restarted node credited the SAME content AGAIN (the settled-content "
                       "registry is process-persistent only: a restart forgets what was settled)")
        elif wid2:
            outcome = (f"the restarted node admitted the re-submission (HTTP {st2}) but did not credit "
                       f"it fully (settled MACs {cred2.get('settled_macs')})")
        else:
            outcome = f"the restarted node REFUSED the re-submission (HTTP {st2}: {rj2.get('error')})"
        self.ev["I8"] = {"first_claim": {"http": st1, "work_id": wid1, "verified": res1.get("verified"),
                                         "settle_s": t1, "credit": cred1},
                         "restart": {"killed_node_pid": old_pid, "signal": "SIGTERM (node process only)",
                                     "holder_pid": D.holder.pid, "holder_survived": holder_alive,
                                     "new_node_pid": new_pid, "same_netns": new_netns == old_netns,
                                     "same_mntns": new_mntns == old_mntns, "netns_id": new_netns,
                                     "data_dir": D.datadir, "api_up_after_s": api_after,
                                     "api_key_sha256_prefix_after_restart": self.key_prefixes["D_after_restart"],
                                     "old_key_still_valid": old_key_valid,
                                     "old_key_probe_http": st_old},
                         "resubmission": {"http": st2, "error": rj2.get("error"), "work_id": wid2,
                                          "status": (res2 or {}).get("status"),
                                          "verified": (res2 or {}).get("verified"), "settle_s": t2,
                                          "credit": cred2, "key_used": "old (persisted api_keys.txt)" if old_key_valid else "new"},
                         "credited_again": again, "outcome": outcome,
                         "re_peer": {"D_log_lines": repeer, "D_peer_LEFT_lines": d_left,
                                     "seed_side": seed_side,
                                     "seed_kept_restarted_session": seed_kept,
                                     "seed_peers_api": (api_a or {}).get("peers") if st == 200 else None,
                                     "re_peered": bool(repeer),
                                     "note": "re_peered reflects D's own 'connected to seed' line (TCP + "
                                             "accept on the seed); seed_kept_restarted_session says whether "
                                             "the seed kept that session (its last event after the kill)"},
                         "same_namespaces": same_ns}
        performed = bool(cred1["credited"]) and wid2 is not None and res2 is not None
        self.gates["I8"] = bool(performed and same_ns and api_after is not None)
        if again:
            self.findings.append(
                "I8 restart-safe registry: NOT restart-safe - after the node PROCESS was killed and "
                "restarted in the same namespaces and data dir, the SAME content was admitted and "
                "credited FULL credit again (the settled-content registry is process-persistent only; "
                "only api_keys.txt persisted on the private tmpfs).")
        if repeer and not seed_kept:
            self.findings.append(
                "I8 re-peering: the restarted node logged 'connected to seed', but the seed's log shows "
                f"the session events {seed_events} after the kill - the restarted node's session was NOT "
                f"kept by the seed; the seed's peer count after the restart: "
                f"{self.ev['I8']['re_peer']['seed_peers_api']}.")
    def gate_i9(self):
        self.step("[I9] the parser attack against isolated node B (DEF-432)")
        craft = bytearray()
        craft.append(1)                                   # version
        craft += struct.pack("<I", N) * 3                 # dims
        for i in range(6):
            craft += (i + 1).to_bytes(32, "little")       # field elements
        craft += struct.pack("<I", 0xFFFFFFFF)            # THE attack: tnv = 2^32 - 1
        craft += struct.pack("<I", 2)                     # td
        craft += struct.pack("<I", 3)                     # onv (never reached)
        craft += struct.pack("<I", 2)                     # od
        craft += bytes(64)
        b2 = self.wl["batches"]["b2"]
        st, rj, _ = self.rpost("B", "/register_dataset", {"n": N, "batches": [b2]}, what="dataset b2 (attack)")
        dcid_b2 = rj.get("dataset_cid")
        off = self.log_offset("B")
        st9, rj9, _ = self.rpost("B", "/submit_gemm",
                                 {"n": N, "a": self.wl["a_hex"], "b": b2, "c": bytes(N * N * 32).hex(),
                                  "proof": craft.hex(), "model_cid": self.mcid_b,
                                  "dataset_cid": dcid_b2, "batch_index": 0}, what="parser attack")
        wid9 = rj9.get("work_id")
        res9 = None
        if wid9:
            res9, t9, _ = self.settle("B", wid9, timeout=120)
        time.sleep(1.0)
        def_lines = self.grep_lines(self.log_from("B", off), "DEF-432")
        st, api_b = self.get("B", "/api")
        alive = st == 200 and isinstance(api_b, dict) and "network" in api_b
        refused = (st9 == 400) or (res9 is not None and res9.get("verified") is not True)
        self.ev["I9"] = {"http": st9, "error": rj9.get("error"), "work_id": wid9,
                         "claim_status": (res9 or {}).get("status"),
                         "claim_verified": (res9 or {}).get("verified"),
                         "def432_log_lines": def_lines[:4], "B_alive_after": alive,
                         "attack": "tnv = 0xFFFFFFFF (the ~687 GB allocation blob) with fresh content b2"}
        self.gates["I9"] = bool(alive and refused and bool(def_lines))
        self.say(f"   parser attack -> HTTP {st9} error={rj9.get('error')!r} claim verified="
                 f"{(res9 or {}).get('verified')} DEF-432 in log={bool(def_lines)} B alive={alive}")

    def run_all(self):
        self.boot()
        self.gate_i1()
        self.gate_i2()
        self.gate_i3()
        self.workload()
        self.gate_i4_i5()
        self.gate_i6()
        self.gate_i7()
        self.gate_i8()
        self.gate_i9()

    # ------------------------------------------------------------ the receipt
    def cleanup_and_receipt(self):
        self.cleanup = self.fleet.destroy()
        for p in self.extra_procs:
            if p.poll() is None:
                p.kill()
                p.wait()
        # I10: every process this script started is gone; the outer stack is clean
        i10 = {"survivors": self.cleanup["survivors"], "killed": self.cleanup["killed_pids"],
               "outer_links_after": self.cleanup["outer_links_after"],
               "veth_or_bridge_remaining": self.cleanup["veth_or_bridge_remaining"],
               "bridge_deleted": self.cleanup["bridge_deleted"], "errors": self.cleanup["errors"]}
        i10["tracked_pids"] = len(self.cleanup["killed_pids"])
        self.ev["I10"] = i10
        self.gates["I10"] = bool(not i10["survivors"] and not i10["veth_or_bridge_remaining"]
                                 and i10["outer_links_after"] == ["lo"])
        self.say(f"== [I10] cleanup: survivors={i10['survivors']} outer links={i10['outer_links_after']} ==")
        leaks = self.check_logs_for_keys()
        if leaks:
            self.aborted = (self.aborted or "") + f" FATAL: API key pattern found in {leaks}"
        prov = provenance.collect(
            repo=self.args.repo, node_bin=self.node_bin, build_type=self.args.build_type,
            node_cmd=self.args.node_cmd or " | ".join(
                f"{n}: {self.nodes[n].inner_cmds[0]}" for n in ("A", "B", "C", "D") if n in self.nodes
                and self.nodes[n].inner_cmds),
            experiment_cmd=" ".join(sys.argv))
        provenance.guard(prov)
        node_cmds = {n: f"nsenter --target <holder {self.nodes[n].holder.pid}> --net --mount -- bash -c "
                        f"{shlex.quote(self.nodes[n].inner_cmds[0])}  # env HSMA_TESTNET_CPU_FOLD=1; "
                        f"cwd (private tmpfs) {self.nodes[n].datadir}; explorer :{self.nodes[n].xport}"
                     for n in ("A", "B", "C", "D") if n in self.nodes and self.nodes[n].inner_cmds}
        fleet_nodes = []
        for (name, ip, port, xport, flags, cpu) in NODES:
            if name not in self.nodes:
                continue
            nd = self.nodes[name]
            e = (self.ev.get("I1", {}).get("nodes", {}) or {}).get(name, {})
            fleet_nodes.append({
                "name": name, "ip": ip, "p2p_port": port, "explorer_port": xport, "boot_flags": flags,
                "cpu_pinning": f"cpu {cpu}" if cpu is not None else "unpinned",
                "cpu_allowed_list_seen": e.get("node_cpu_allowed_list"),
                "holder_pid": nd.holder.pid, "node_pids": [p.pid for p in nd.started if p is not nd.holder],
                "launch_command_inside_namespaces": nd.inner_cmds[0] if nd.inner_cmds else None,
                "launch_command_outer": node_cmds.get(name),
                "netns_id": e.get("netns_id"), "holder_userns": e.get("holder_userns"),
                "node_process_userns": e.get("node_process_userns"),
                "mount_namespace": e.get("holder_mntns"),
                "interfaces_inside": e.get("interfaces"), "addresses_inside": e.get("addresses"),
                "routes_inside": e.get("routes"), "uid_seen_inside": e.get("uid_seen_inside"),
                "private_tmpfs": {"mountinfo": e.get("tmp_mountinfo"), "device": e.get("tmp_device"),
                                  "mount_id": e.get("tmp_mount_id"), "data_dir": nd.datadir},
                "veth_pair": {"node_end": nd.veth, "bridge_end": nd.veth_outer},
                "node_log_outer_path": nd.logpath, "rss": e.get("node_rss")})
        gate_text = {
            "I1": "ISOLATION EVIDENCE: four distinct kernel network stacks (ids distinct from each other and from the outer stack), each node sees exactly lo + its own veth, uid 0 inside, own loopback unreachable from outside",
            "I2": "PRIVATE STATE: each node's working dir on its own tmpfs, A's marker invisible in B/C/D and in the outer namespace, four distinct API keys (sha256 prefixes), keys refused across nodes",
            "I3": "PEERING ACROSS STACKS: B, C and D each hold an ESTABLISHED TCP session from their OWN stack to the seed at 10.0.0.2:32233 (log line + /proc/net/tcp inside the stack)",
            "I4": "THE SPLIT on isolated node B: an external-proof claim settles with gemm_ms=0 / prove_ms=0 and the 4225/4225 Python mirror",
            "I5": "CROSS-NODE DOUBLE-COUNT measured and recorded (the same (n,a,b) to A and B; the outcome is stated in words, not forced)",
            "I6": "PARTITION: B's link severed from OUTSIDE its namespace, B's API unreachable from the outer namespace (error type recorded), the child claim naming A's parent refused on B with 400 UNKNOWN_PARENT, link healed and B's re-dial to the seed recorded",
            "I7": "DEGRADED LINK: under netem delay 50ms loss 10% (both ends of C's link) a claim on C still settles; settlement times recorded with and without impairment",
            "I8": "CRASH + RESTART measured: D's node process killed and restarted in the SAME namespaces and data dir; the SAME content re-submitted; the outcome stated in words",
            "I9": "THE PARSER ATTACK survives isolation: the DEF-432 blob against B is refused (claim not verified), DEF-432 is named, B keeps serving",
            "I10": "CLEANUP: every node process and namespace holder started by the script is gone (0 survivors) and no veth/bridge remains in the outer namespace",
        }
        gates = [{"gate": k, "name": gate_text[k],
                  "pass": (self.gates[k] if k in self.gates else None),
                  **({} if k in self.gates else {"note": "not reached (aborted before this gate)"})}
                 for k in gate_text]
        known = [k for k in gate_text if k in self.gates]
        all_pass = bool(known) and all(self.gates[k] for k in known) and len(known) == len(gate_text)
        if self.aborted:
            verdict = f"ABORTED: {self.aborted} - the gates above that ran are recorded honestly; the rest were not reached"
        elif all_pass:
            verdict = ("P18 KERNEL-ISOLATED FLEET REHEARSAL VERIFIED on ONE kernel: four nodes in separate "
                       "network + mount namespaces (own loopbacks, own routing tables, private tmpfs, "
                       "separate keys and registries) formed a fleet across stacks; the split settled on an "
                       "isolated node with zero recompute; the cross-node double-count was measured live "
                       f"(double-count observed: {str(self.ev.get('I5', {}).get('double_count_observed')).lower()}); "
                       "a real link-down partition made B unreachable and its registry node-local boundary "
                       "held (400 UNKNOWN_PARENT); a netem-impaired link still settled; a crashed node "
                       "restarted in the same namespaces and its registry outcome was measured; the parser "
                       "attack was refused; cleanup left nothing behind. This is NOT a second physical machine.")
        else:
            verdict = "VERDICT: FAIL/PARTIAL - the failing gates above ARE the honest gaps"
        i5 = self.ev.get("I5", {})
        i8 = self.ev.get("I8", {})
        i6 = self.ev.get("I6", {})
        receipt = {
            "experiment": "hsma_p18_fleet_isolated",
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "software_commit": prov["git_commit"],
            "aborted": self.aborted,
            "isolation_model": {
                "outer_namespace": self.ev.get("outer"),
                "how": "the launcher runs inside ONE outer user+net namespace (unshare -Urn); every node "
                       "has a namespace HOLDER (unshare -Urn -m sleep) and the node binary is entered into "
                       "the holder's network and mount namespaces with nsenter -t <holder> -n -m; the "
                       "node's working dir is a private tmpfs mounted over /tmp inside its mount namespace; "
                       "nodes reach each other ONLY through their veth end on a virtual bridge in the outer "
                       "namespace (10.0.0.0/24); links are severed and impaired from the outer namespace",
                "user_namespace_note": "the holder of every node owns a distinct user namespace, but the "
                                       "node PROCESS runs as uid 0 of the OUTER user namespace: joining "
                                       "the holder's user namespace with nsenter -U is refused on this "
                                       "host ('setgroups failed: Operation not permitted'). A compromised "
                                       "node process would therefore still hold capabilities over the other "
                                       "nodes' links. The receipt records both user-namespace inodes per node.",
                "cpu_pinning": "A pinned to cpu 0, B pinned to cpu 1, C and D unpinned (the host has 2 CPUs)",
                "worker": "build/claim_worker runs in the OUTER namespace as a separate process",
                "client": "this script (the client) runs in the outer namespace and talks to every node "
                          "at its 10.0.0.x address across the bridge",
            },
            "fleet": {
                "topology": "A (seed 10.0.0.2, recompute) <- B (external-proof, cpu 1) + C (open, queue-cap 1) + D (strict); all links via br0 10.0.0.1/24",
                "bridge": {"name": self.fleet.bridge, "cidr": self.fleet.bridge_cidr},
                "nodes": fleet_nodes,
                "node_cmds": node_cmds,
                "apis_at_boot": {n: {k: v for k, v in (self.apis.get(n) or {}).items()
                                     if k in ("network", "version", "epoch", "peers", "demand_policy",
                                              "shape_law", "verify_mode", "queue_cap", "chain_bounds")}
                                 for n in self.apis},
                "boot": self.ev.get("boot"),
            },
            "gate_flags": {k: self.gates.get(k) for k in gate_text},
            "gates": gates,
            "measurements": self.ev,
            "findings": self.findings,
            "verdict": verdict,
            "honest_scope": {
                "what_this_is": "ONE Linux kernel: four node processes each in its own NETWORK namespace "
                                "(own loopback, own routing table, own veth end) and own MOUNT namespace "
                                "(private tmpfs for keys and data), with separate API keys and separate "
                                "in-memory registries, connected only through veth links on a virtual "
                                "bridge; real link-down partitions and real netem impairment applied from "
                                "OUTSIDE the node's namespace",
                "what_this_is_NOT": "a second physical machine: the kernel, the RAM, the scheduler and the "
                                    "2 CPUs are shared; one operator (this script) launches and observes "
                                    "everything; the node processes share the outer user namespace (see "
                                    "isolation_model.user_namespace_note); no adversarial infrastructure "
                                    "beyond the impairments applied here",
                "open_items": ["the two-PHYSICAL-machine run",
                               f"cross-node once-only settlement (T3) - measured here, double-count observed: "
                               f"{str(i5.get('double_count_observed')).lower()}",
                               "the independent review"],
                "restart_safe_registry_measured": (i8.get("outcome") or "not reached"),
                "api_key": "REDACTED (policy: never stored or logged; only sha256 prefixes are recorded)",
            },
            "timing": {"total_s": round(time.time() - self.t_start, 1), "steps": self.steps},
            "provenance": prov,
        }
        out = json.dumps(receipt, indent=1)
        if KEY_PATTERN.search(out):
            print("FATAL: receipt contains an API-key pattern - refusing to write", file=sys.stderr)
            return 2
        os.makedirs(os.path.dirname(self.receipt_path), exist_ok=True)
        with open(self.receipt_path, "w") as f:
            f.write(out)
        self.say(f"   receipt -> {self.receipt_path} ({len(out)} bytes, key-pattern scanned)")
        self.say("== verdict ==")
        for g in gates:
            self.say(f"   [{'PASS' if g['pass'] else 'FAIL' if g['pass'] is False else 'NOT REACHED'}] {g['gate']} {g['name'][:90]}")
        for fnd in self.findings:
            self.say(f"   FINDING: {fnd}")
        self.say(f"   {verdict}")
        return 0 if (all_pass and not self.aborted) else 1


def _on_term(signum, _frame):
    raise SystemExit(f"signal {signum}")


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
    if not args.node_bin:
        raise SystemExit("FATAL: pass --node-bin (the epoch_node binary path)")
    signal.signal(signal.SIGTERM, _on_term)
    signal.signal(signal.SIGHUP, _on_term)
    exp = Experiment(args)
    try:
        exp.run_all()
    except (Exception, SystemExit, KeyboardInterrupt) as e:
        exp.aborted = f"{type(e).__name__}: {e}"
        traceback.print_exc()
    return exp.cleanup_and_receipt()


if __name__ == "__main__":
    sys.exit(main())
