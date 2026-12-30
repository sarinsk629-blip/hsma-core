#!/usr/bin/env python3
"""
HSMA :: netns_fleet.py - PER-NODE KERNEL ISOLATION for one-host fleet
experiments (the P18 helper; used by fleet_isolated_rehearsal.py).

The external audit of the three-process rehearsal said: "All three
processes running on one physical host, using loopback addresses ... They
do not establish resilience against independent operators, different
machines, network partitions or adversarial infrastructure." A second
physical machine is not available. The strongest fleet ONE Linux kernel
can express, for an UNPRIVILEGED user, is per-node kernel isolation:

  * ONE outer user+net namespace hosts the experiment itself (the launcher
    runs `unshare -Urn python3 ...`; inside it the process is uid 0 with
    full capabilities OVER THAT NAMESPACE ONLY, and it owns a private
    network stack that is not connected to the host's).
  * Every node gets a namespace HOLDER process (`unshare -Urn -m sleep`)
    which keeps a user + network + mount namespace alive across node
    restarts. The node binary is entered into the holder's network and
    mount namespaces with `nsenter -t <holder> -n -m` (the `-U` join is
    refused on this host: "nsenter: setgroups failed: Operation not
    permitted" - so the node PROCESS runs as uid 0 of the OUTER user
    namespace; the receipt records the user-namespace inode of the holder
    and of the node process separately and never blurs the difference).
  * Each node has its OWN loopback (unreachable from any other namespace)
    and ONE veth end inside its namespace; the other veth end sits on a
    virtual bridge in the outer namespace, which forwards between the
    stacks. Links are therefore severed and impaired FROM OUTSIDE the
    node's namespace: `ip link set <outer end> down` is a real partition
    (the node's own routing table and sockets see it), `tc qdisc ... netem`
    is real link impairment.
  * Each node's working directory lives on a PRIVATE tmpfs mounted over
    /tmp inside its mount namespace: keys (api_keys.txt) and data never
    touch the host's /tmp and vanish with the namespace.

Everything here is process bookkeeping: every PID this module starts is
tracked and destroyed (SIGTERM, then SIGKILL) - never by name pattern,
because the host may run other nodes that must not be touched. As a
best-effort safety net every child sets PR_SET_PDEATHSIG so an abnormally
killed launcher cannot orphan a holder.
"""
import ctypes
import os
import shlex
import signal
import subprocess
import time

PR_SET_PDEATHSIG = 1
HOLDER_SLEEP_S = 3600          # the holder's own upper bound (it is killed earlier)


def _pdeathsig():
    """preexec_fn: die (SIGKILL) when the launcher thread dies - best effort."""
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        libc.prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)
    except Exception:
        pass


def readlink(path):
    try:
        return os.readlink(path)
    except OSError as e:
        return f"ERROR:{e.strerror}"


def run(cmd, timeout=120, check=True, input_text=None, env=None):
    """Run a command in the OUTER namespace; raise with stderr on failure."""
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                       input=input_text, env=env)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} -> rc={r.returncode}: {r.stderr.strip()[:300]}")
    return r


def pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


class IsolatedNode:
    """One fleet member: its holder, its veth pair, its private tmpfs dir."""

    def __init__(self, name, ip, port, xport, flags, cpu=None, tmpfs_size=None):
        self.name = name
        self.ip = ip
        self.port = port
        self.xport = xport          # explorer API = node port + 1000
        self.flags = flags
        self.cpu = cpu              # None = unpinned
        self.tmpfs_size = tmpfs_size   # e.g. "16k": a SMALL private disk (the disk-full experiment)
        self.veth = f"v{name}"          # the node's end (inside its netns)
        self.veth_outer = f"v{name}0"   # the bridge end (outer netns)
        self.datadir = f"/tmp/hsma_isolated/node_{name}"   # on the PRIVATE tmpfs
        self.logpath = None         # OUTER path of the node's log
        self.holder = None          # the Popen of the namespace holder
        self.proc = None            # the Popen of the CURRENT node process
        self.launches = []          # every node launch (outer argv list), in order
        self.inner_cmds = []        # the command as it runs INSIDE the namespaces
        self.started = []           # every Popen ever started for this node


class NetnsFleet:
    """The outer-namespace side: bridge, veths, holders, lifecycle."""

    def __init__(self, scratch, bridge="br0", bridge_ip="10.0.0.1", prefix=24):
        self.scratch = os.path.abspath(scratch)
        self.bridge = bridge
        self.bridge_cidr = f"{bridge_ip}/{prefix}"
        self.bridge_ip = bridge_ip
        self.prefix = prefix
        self.nodes = {}
        self.outer_netns = None
        self.outer_userns = None
        self.outer_lo_up = None

    # ------------------------------------------------------------ outer ns
    def outer_up(self):
        """Bring the OUTER namespace's own loopback up (the launcher's stack)."""
        self.outer_netns = readlink("/proc/self/ns/net")
        self.outer_userns = readlink("/proc/self/ns/user")
        run(["ip", "link", "set", "lo", "up"])
        self.outer_lo_up = "UP" in run(["ip", "-o", "link", "show", "lo"]).stdout.split("<")[1].split(">")[0]

    def outer_links(self):
        out = run(["ip", "-o", "link", "show"]).stdout
        return [ln.split(": ", 1)[1].split(": ", 1)[0].split("@", 1)[0]
                for ln in out.splitlines() if ": " in ln]

    def create_bridge(self):
        run(["ip", "link", "add", self.bridge, "type", "bridge"])
        run(["ip", "link", "set", self.bridge, "up"])
        run(["ip", "addr", "add", self.bridge_cidr, "dev", self.bridge])

    # ------------------------------------------------------------ one node
    def add_node(self, node):
        """Holder + veth + bridge port + the node's own lo/address + private tmpfs."""
        node.logpath = os.path.join(self.scratch, f"node_{node.name}.log")
        node.holder = subprocess.Popen(
            ["unshare", "-Urn", "-m", "sleep", str(HOLDER_SLEEP_S)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, cwd=self.scratch, preexec_fn=_pdeathsig)
        node.started.append(node.holder)
        h = node.holder.pid
        # wait until the holder has actually executed unshare (its netns differs)
        for _ in range(100):
            if readlink(f"/proc/{h}/ns/net") != self.outer_netns:
                break
            time.sleep(0.05)
        else:
            raise RuntimeError(f"node {node.name}: holder never entered its own netns")
        run(["ip", "link", "add", node.veth, "type", "veth", "peer", "name", node.veth_outer])
        run(["ip", "link", "set", node.veth, "netns", str(h)])
        run(["ip", "link", "set", node.veth_outer, "master", self.bridge])
        run(["ip", "link", "set", node.veth_outer, "up"])
        self.ns(node, "ip", "link", "set", "lo", "up")
        self.ns(node, "ip", "addr", "add", f"{node.ip}/{self.prefix}", "dev", node.veth)
        self.ns(node, "ip", "link", "set", node.veth, "up")
        # the PRIVATE tmpfs: mounted over /tmp inside the holder's mount namespace
        mount_cmd = ["mount", "-t", "tmpfs"] + (["-o", f"size={node.tmpfs_size}"] if node.tmpfs_size else []) + ["tmpfs", "/tmp"]
        self.ns(node, *mount_cmd, mount_ns=True)
        self.ns(node, "mkdir", "-p", node.datadir, mount_ns=True)
        self.nodes[node.name] = node
        return node

    def ns(self, node, *cmd, mount_ns=False, check=True, timeout=120, input_text=None):
        """Run a command INSIDE the node's namespaces (net; optionally mount)."""
        base = ["nsenter", "--target", str(node.holder.pid), "--net"]
        if mount_ns:
            base.append("--mount")
        return run(base + ["--"] + list(cmd), timeout=timeout, check=check,
                   input_text=input_text)

    def start_node(self, node, node_bin, extra_env=None):
        """Launch the node binary inside the node's net+mount namespaces,
        CPU-pinned when the node declares a cpu. Returns the Popen."""
        node_bin = os.path.abspath(node_bin)
        env = dict(os.environ)
        env["HSMA_TESTNET_CPU_FOLD"] = "1"
        for kv in extra_env or []:
            k, v = kv.split("=", 1)
            env[k] = v
        inner = f"cd {shlex.quote(node.datadir)} && exec "
        if node.cpu is not None:
            inner += f"taskset -c {node.cpu} "
        inner += f"{shlex.quote(node_bin)} {node.port} {node.flags}"
        cmd = ["nsenter", "--target", str(node.holder.pid), "--net", "--mount",
               "--", "bash", "-c", inner]
        logf = open(node.logpath, "ab")
        try:
            p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=logf,
                                 stderr=subprocess.STDOUT, cwd=self.scratch,
                                 env=env, preexec_fn=_pdeathsig)
        finally:
            logf.close()
        node.proc = p
        node.started.append(p)
        node.launches.append(cmd)
        node.inner_cmds.append(inner)
        return p

    def stop_node(self, node, timeout=10.0):
        """Kill the node PROCESS (never the holder). Returns True if it had to kill."""
        p = node.proc
        if p is None:
            return False
        if p.poll() is not None:
            return False
        p.send_signal(signal.SIGTERM)
        try:
            p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=10)
        return True

    # ------------------------------------------------------------ the links
    def sever(self, node):
        """PARTITION: the bridge end of the node's veth goes down (from outside)."""
        run(["ip", "link", "set", node.veth_outer, "down"])

    def heal(self, node):
        run(["ip", "link", "set", node.veth_outer, "up"])

    def netem_add(self, node, spec="delay 50ms loss 10%", inside_too=True):
        run(["tc", "qdisc", "add", "dev", node.veth_outer, "root", "netem"] + spec.split())
        if inside_too:
            self.ns(node, "tc", "qdisc", "add", "dev", node.veth, "root", "netem", *spec.split())

    def netem_del(self, node, inside_too=True):
        run(["tc", "qdisc", "del", "dev", node.veth_outer, "root"], check=False)
        if inside_too:
            self.ns(node, "tc", "qdisc", "del", "dev", node.veth, "root", check=False)

    def outer_qdisc(self, node):
        return run(["tc", "-o", "qdisc", "show", "dev", node.veth_outer]).stdout.strip()

    def inner_qdisc(self, node):
        return self.ns(node, "tc", "-o", "qdisc", "show", "dev", node.veth).stdout.strip()

    def outer_link(self, node):
        return run(["ip", "-d", "-o", "link", "show", node.veth_outer]).stdout.strip()

    def inner_link(self, node):
        return self.ns(node, "ip", "-d", "-o", "link", "show", node.veth).stdout.strip()

    def inner_routes(self, node):
        return self.ns(node, "ip", "-o", "route", "show").stdout.strip().splitlines()

    # ------------------------------------------------------------ evidence
    def isolation_evidence(self, node):
        """What a process INSIDE the node's namespaces sees (collected via nsenter)."""
        e = {"name": node.name, "holder_pid": node.holder.pid}
        e["netns_id"] = self.ns(node, "readlink", "/proc/self/ns/net").stdout.strip()
        links = self.ns(node, "ip", "-o", "link", "show").stdout.splitlines()
        e["interfaces"] = [ln.split(": ", 1)[1].split(": ", 1)[0].split("@", 1)[0]
                           for ln in links if ": " in ln]
        e["addresses"] = [ln.strip() for ln in self.ns(node, "ip", "-o", "addr", "show").stdout.splitlines() if ln.strip()]
        e["routes"] = self.inner_routes(node)
        r = self.ns(node, "id", "-u", mount_ns=True)
        e["uid_seen_inside"] = r.stdout.strip() or r.stderr.strip()
        e["holder_userns"] = readlink(f"/proc/{node.holder.pid}/ns/user")
        e["holder_mntns"] = readlink(f"/proc/{node.holder.pid}/ns/mnt")
        e["holder_netns_from_outside"] = readlink(f"/proc/{node.holder.pid}/ns/net")
        try:
            with open(f"/proc/{node.holder.pid}/uid_map") as f:
                e["holder_uid_map"] = " ".join(f.read().split())
        except OSError as ex:
            e["holder_uid_map"] = f"ERROR:{ex.strerror}"
        if node.proc is not None and node.proc.poll() is None:
            e["node_pid"] = node.proc.pid
            e["node_process_userns"] = readlink(f"/proc/{node.proc.pid}/ns/user")
            e["node_process_netns"] = readlink(f"/proc/{node.proc.pid}/ns/net")
            e["node_process_mntns"] = readlink(f"/proc/{node.proc.pid}/ns/mnt")
            try:
                with open(f"/proc/{node.proc.pid}/status") as f:
                    for ln in f:
                        if ln.startswith("Cpus_allowed_list"):
                            e["node_cpu_allowed_list"] = ln.split(":", 1)[1].strip()
                        elif ln.startswith("VmRSS"):
                            e["node_rss"] = ln.split(":", 1)[1].strip()
            except OSError:
                pass
        else:
            e["node_pid"] = None
        # the private tmpfs over /tmp, as the node's own mount namespace sees it
        # (only the tmpfs line is kept: the host's overlay root path also ends
        # in "/tmp" on some hosts and would otherwise match the mount point)
        mi = self.ns(node, "awk", '$5=="/tmp"', "/proc/self/mountinfo",
                     mount_ns=True).stdout.strip().splitlines()
        e["tmp_mountinfo"] = [ln.strip() for ln in mi if ln.strip() and " - tmpfs " in ln]
        e["tmp_is_private_tmpfs"] = len(e["tmp_mountinfo"]) == 1
        if e["tmp_is_private_tmpfs"]:
            f = e["tmp_mountinfo"][0].split()
            e["tmp_mount_id"] = f[0]
            e["tmp_device"] = f[2]
            e["tmp_mount_point"] = f[4]
        return e

    def tmp_marker_probe(self, writer, readers=(), marker=None):
        """Write a marker into `writer`'s private /tmp, look for it in every
        reader's /tmp and in the OUTER namespace. Returns the observations."""
        marker = marker or f"marker_from_{writer.name}"
        self.ns(writer, "sh", "-c", f"echo {marker} > /tmp/{marker}", mount_ns=True)
        res = {"marker": marker, "writer": writer.name, "visible_in": {}, "writer_listing": None}
        res["visible_in"][writer.name] = self.ns(
            writer, "test", "-e", f"/tmp/{marker}", mount_ns=True, check=False).returncode == 0
        res["writer_listing"] = self.ns(writer, "ls", "-1", "/tmp", mount_ns=True).stdout.split()
        for rd in readers:
            res["visible_in"][rd.name] = self.ns(
                rd, "test", "-e", f"/tmp/{marker}", mount_ns=True, check=False).returncode == 0
            res["visible_in"][rd.name + "_listing"] = self.ns(rd, "ls", "-1", "/tmp", mount_ns=True).stdout.split()
        res["visible_in"]["OUTER"] = os.path.exists(f"/tmp/{marker}")
        return res

    # ------------------------------------------------------------ teardown
    def destroy(self):
        """Kill every node process and holder THIS fleet started, delete the
        bridge, and verify nothing survives. Returns the cleanup evidence."""
        ev = {"killed_pids": [], "survivors": [], "outer_links_after": None,
              "bridge_deleted": False, "errors": []}
        for node in self.nodes.values():
            if node.proc is not None:
                self.stop_node(node)
        time.sleep(0.5)
        for node in self.nodes.values():
            for p in node.started:
                pid = p.pid
                if p.poll() is None:
                    try:
                        p.send_signal(signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        p.kill()
                        p.wait(timeout=5)
                    except Exception as ex:
                        ev["errors"].append(f"pid {pid}: {ex}")
                ev["killed_pids"].append({"node": node.name, "pid": pid,
                                          "role": "holder" if p is node.holder else "node"})
        time.sleep(0.5)
        for node in self.nodes.values():
            for p in node.started:
                if p.poll() is None or pid_alive(p.pid):
                    ev["survivors"].append(p.pid)
        # the bridge (the veths die with their holders' namespaces)
        if self.bridge in self.outer_links():
            r = run(["ip", "link", "del", self.bridge], check=False)
            ev["bridge_deleted"] = r.returncode == 0
            if r.returncode != 0:
                ev["errors"].append(f"bridge del: {r.stderr.strip()[:200]}")
        else:
            ev["bridge_deleted"] = True
        time.sleep(0.5)
        ev["outer_links_after"] = self.outer_links()
        ev["veth_or_bridge_remaining"] = [l for l in ev["outer_links_after"]
                                          if l != "lo"]
        return ev
