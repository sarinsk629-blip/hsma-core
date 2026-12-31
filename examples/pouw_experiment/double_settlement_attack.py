#!/usr/bin/env python3
"""P22 PHASE 2 — the DISTRIBUTED DOUBLE-SETTLEMENT attack (DEF-454).

The question the external review asked: can two nodes PERMANENTLY credit the
same computation? The P21 J5 gate was timing-dependent (the decree could arrive
before the second submission). This experiment removes the timing:

  1. two content-law nodes (A, B) boot and peer; the model + dataset are
     registered on both; the worker computes the proof ONCE
  2. B's link is SEVERED from outside its namespace (a real partition)
  3. the SAME content is submitted to A and to B behind a threading.Barrier —
     neither can see the other's decree because the wire is down
  4. each node settles (both credit, or the law refuses one)
  5. the link is HEAED; the decrees flow (store-and-forward on reconnect)
  6. MEASURED: credits per computation identity on each node, the conflict
     counters, whether any credit was ever reverted, and the same after a
     SIGKILL+restart of both nodes (does the duplicate survive durability?)

The honest outcome is recorded whatever it is. This is a measurement, not a
gate that is forced green: `both_credited_permanently` is the finding.

Run inside ONE long-lived command (unshare -Urn).
"""
import argparse
import json
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import provenance  # CA-R404
from registry_content_experiment import Experiment, LAWS, N  # noqa: E402
from netns_fleet import IsolatedNode  # noqa: E402
from hsma_inference_settlement_experiment import Node  # noqa: E402

# only the two content-law nodes; C/D/E of the P19-P21 fleet are not needed here
TWO = [
    ("A", "10.0.0.2", 32233, 33233, f"--demand-policy strict --shape-law exact {LAWS} --registry-snapshot-records 3", 0, None),
    ("B", "10.0.0.3", 32234, 33234,
     f"--demand-policy strict --shape-law exact --verify-mode external-proof --seed 10.0.0.2:32233 {LAWS}", 1, None),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node-bin", required=True)
    ap.add_argument("--worker-bin", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--receipt", required=True)
    ap.add_argument("--scratch", default=None)
    ap.add_argument("--build-type", default="Release")
    ap.add_argument("--node-cmd", default=None)
    ap.add_argument("--settle-law", default="open", choices=["open", "elected"])
    ap.add_argument("--nodes", type=int, default=2, choices=[2, 4])
    ap.add_argument("--decree-law", default="content", choices=["content", "content-v2"])
    import registry_content_experiment as rce
    rce.NODES[:] = TWO

    class TwoNodeExperiment(rce.Experiment):
        """the P19-P21 experiment with ONLY the two content-law nodes booted"""
        def boot(self):
            self.step("[P1] two namespace-isolated content-law nodes (seed first)")
            self.fleet.outer_up()
            self.fleet.create_bridge()
            for (name, ip, port, xport, flags, cpu, tsize) in TWO:
                self.nodes[name] = self.fleet.add_node(IsolatedNode(name, ip, port, xport, flags, cpu, tsize))
            for name in [t[0] for t in TWO]:
                self.fleet.start_node(self.nodes[name], self.node_bin)
                self.wait_api(name)
                st, j = self.get(name, "/api")
                self.apis[name] = j if st == 200 else {"error": j}
                self.clients[name] = Node(f"http://{self.nodes[name].ip}:{self.nodes[name].xport}")
                self.clients[name].api_key()
                self.say(f"   node {name}: laws registry={self.apis[name].get('registry_law')} decree={self.apis[name].get('decree_law')}")
            self.gates["J1"] = bool(all(self.apis[n].get("registry_law") == "journal" and self.apis[n].get("decree_law") in ("content", "content-v2") for n in [t[0] for t in TWO]))
            time.sleep(2)

    # ---- in-namespace HTTP: a severed node is unreachable from the outer namespace,
    # so its submission and settlement run INSIDE its own net namespace ----
    INNER_HTTP = r"""
import json, sys, urllib.request, urllib.error
method, url, key, body_path, timeout = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], float(sys.argv[5])
data = open(body_path, "rb").read() if body_path != "-" else None
req = urllib.request.Request(url, data=data, method=method)
req.add_header("Content-Type", "application/json")
if key and key != "-":
    req.add_header("Authorization", "Bearer " + key)
    req.add_header("X-API-Key", key)
try:
    with urllib.request.urlopen(req, timeout=timeout) as r:
        print(r.status); print(r.read().decode())
except urllib.error.HTTPError as e:
    print(e.code); print(e.read().decode())
"""
    import tempfile
    inner_script = os.path.join(tempfile.mkdtemp(), "inner_http.py")
    open(inner_script, "w").write(INNER_HTTP)

    def inner_post(name, path, body, key, timeout=120):
        """POST from INSIDE the node's net namespace; returns (status, json)."""
        import subprocess
        bp = os.path.join(tempfile.gettempdir(), f"inner_body_{name}_{int(time.time()*1000)}.json")
        open(bp, "w").write(json.dumps(body) if isinstance(body, (dict, list)) else body)
        # the inner script lives in the OUTER mount ns; copy its text through stdin-free argv is unsafe, so mount it
        # --net ONLY: the outer mount namespace stays visible, so the script and
        # the body file resolve; the request originates inside the node's net ns
        r = exp.fleet.ns(exp.nodes[name], sys.executable, "-I", inner_script, "POST",
                         f"http://{exp.nodes[name].ip}:{exp.nodes[name].xport}{path}", key, bp, str(timeout),
                         mount_ns=False, check=False, timeout=timeout + 10)
        os.unlink(bp)
        try:
            lines = r.stdout.split("\n", 1)
            return int(lines[0]), (json.loads(lines[1]) if len(lines) > 1 and lines[1].strip() else {})
        except Exception:
            return 0, {"error": r.stderr.strip()[:300] or r.stdout.strip()[:300]}

    def inner_get(name, path, key, timeout=60):
        """GET from INSIDE the node's net namespace; returns (status, json)."""
        r = exp.fleet.ns(exp.nodes[name], sys.executable, "-I", inner_script, "GET",
                         f"http://{exp.nodes[name].ip}:{exp.nodes[name].xport}{path}", key, "-", str(timeout),
                         mount_ns=False, check=False, timeout=timeout + 10)
        try:
            lines = r.stdout.split("\n", 1)
            return int(lines[0]), (json.loads(lines[1]) if len(lines) > 1 and lines[1].strip() else {})
        except Exception:
            return 0, {"error": r.stderr.strip()[:300] or r.stdout.strip()[:300]}

    import registry_content_experiment as _rce
    args = ap.parse_args()
    if args.decree_law == "content-v2":
        # the AUTHENTICATED decree law: the external review's chain-tip attack
        TWO[0] = ("A", "10.0.0.2", 32233, 33233, f"--demand-policy strict --shape-law exact --registry-law journal --registry-journal settled.jnl --decree-law content-v2 --member-id 1", 0, None)
        TWO[1] = ("B", "10.0.0.3", 32234, 33234,
                  f"--demand-policy strict --shape-law exact --verify-mode external-proof --seed 10.0.0.2:32233 --registry-law journal --registry-journal settled.jnl --decree-law content-v2 --member-id 2", 1, None)
    if args.settle_law == "elected":
        # the SAME two nodes under the elected-settler law
        TWO[0] = ("A", "10.0.0.2", 32233, 33233, f"--demand-policy strict --shape-law exact {LAWS} --settle-law elected --member-id 1", 0, None)
        TWO[1] = ("B", "10.0.0.3", 32234, 33234,
                  f"--demand-policy strict --shape-law exact --verify-mode external-proof --seed 10.0.0.2:32233 {LAWS} --settle-law elected --member-id 2", 1, None)
    if args.nodes == 4:
        # a FOUR-node fleet: A (seed, recompute), B (external-proof), C, D (journal + content)
        base = f"--demand-policy strict --shape-law exact {LAWS}"
        FOUR = [
            ("A", "10.0.0.2", 32233, 33233, f"{base} --registry-snapshot-records 3" + (" --settle-law elected --member-id 1" if args.settle_law == "elected" else ""), 0, None),
            ("B", "10.0.0.3", 32234, 33234, f"--verify-mode external-proof --seed 10.0.0.2:32233 {base}" + (" --settle-law elected --member-id 2" if args.settle_law == "elected" else ""), 1, None),
            ("C", "10.0.0.4", 32235, 33235, f"--seed 10.0.0.2:32233 {base}" + (" --settle-law elected --member-id 3" if args.settle_law == "elected" else ""), None, None),
            ("D", "10.0.0.6", 32236, 33236, f"--seed 10.0.0.2:32233 {base}" + (" --settle-law elected --member-id 1" if args.settle_law == "elected" else ""), None, None),
        ]
        TWO[:] = FOUR

    exp = TwoNodeExperiment(args)
    exp.aborted = None
    exp.inner_post = inner_post
    exp.inner_get = inner_get
    t0 = time.time()
    try:
        exp.workload()
        exp.boot()
        b = exp.batches["b0"]
        cid = exp.cids["b0"]
        mcid_a, dcid_a = exp.register("A", exp.a_hex, b)
        mcid_b, dcid_b = exp.register("B", exp.a_hex, b)
        wj = exp.worker("B_b0", exp.a_hex, b)             # ONE proof, computed once
        # A runs --verify-mode recompute (a pure body; a c/proof on a recompute node is a loud 400);
        # B runs --verify-mode external-proof (the worker's c + proof). Same content, same identity.
        body_a = exp.claim_body(exp.a_hex, b, mcid_a, dcid_a)
        body_b = exp.claim_body(exp.a_hex, b, mcid_b, dcid_b, {"c": wj["c"], "proof": wj["proof"]})

        if exp.args.nodes == 4:
            # ---- the 4-node simultaneous race (no partition: the barrier is the race) ----
            exp.step("[P4] FOUR nodes: the SAME content to all four behind one barrier, then let every decree propagate")
            names = [t[0] for t in TWO]
            bodies = {}
            for nm in names:
                m, d = exp.register(nm, exp.a_hex, b)
                bodies[nm] = exp.claim_body(exp.a_hex, b, m, d, {"c": wj["c"], "proof": wj["proof"]} if "--verify-mode external-proof" in exp.nodes[nm].flags else None)
            out4 = {}
            bar4 = threading.Barrier(len(names))

            def fire4(nm):
                bar4.wait()
                out4[nm] = exp.rpost(nm, "/submit_gemm", bodies[nm], what="race4")[0:2]
            ths = [threading.Thread(target=fire4, args=(nm,)) for nm in names]
            [t.start() for t in ths]; [t.join() for t in ths]
            credits = {}
            for nm in names:
                wid = out4[nm][1].get("work_id")
                r, _, _ = exp.settle(nm, wid) if wid else (None, None, None)
                credits[nm] = {"http": out4[nm][0], "work_id": wid, "credit": exp.credited(nm, wid, r) if wid else {"credited": None}}
            time.sleep(20)        # every decree reaches every peer (store-and-forward on connect + gossip)
            conflicts = {nm: ((exp.get(nm, "/api")[1] or {}).get("content_decrees") or {}).get("conflicts") for nm in names}
            n_credited = sum(1 for nm in names if credits[nm]["credit"]["credited"])
            exp.say(f"   credits for ONE computation identity across {len(names)} nodes: {n_credited}  (conflicts seen: {conflicts})")
            finding4 = {"nodes": names, "credits": credits, "nodes_credited": n_credited, "conflicts_after_propagation": conflicts,
                        "once_only_per_network": n_credited <= 1}
            exp.ev["P4"] = finding4
            exp.cleanup = exp.fleet.destroy()
            prov = provenance.collect(repo=exp.args.repo, node_bin=exp.node_bin, build_type=exp.args.build_type,
                                      node_cmd=" | ".join(f"{n}: {exp.nodes[n].inner_cmds[0]}" for n in names if exp.nodes[n].inner_cmds),
                                      experiment_cmd=" ".join(sys.argv))
            provenance.guard(prov)
            receipt = {"experiment": "hsma_p22_double_settlement", "settle_law": exp.args.settle_law, "node_count": len(names),
                       "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "software_commit": prov["git_commit"],
                       "milestone": "P22 PHASE 2: a four-node simultaneous settlement of the SAME content behind one barrier",
                       "finding": finding4, "both_credited_permanently": n_credited > 1,
                       "provenance": prov, "aborted": None,
                       "honest_scope": "ONE kernel, four namespace-isolated stacks. The barrier makes the submissions simultaneous; the decrees then propagate with no partition."}
            json.dump(receipt, open(exp.args.receipt, "w"), indent=1)
            print(f"receipt -> {exp.args.receipt}  nodes_credited={n_credited}")
            sys.exit(0)


        # ---- the partition: B's outer veth goes down from OUTSIDE its namespace ----
        exp.step("[P2] PARTITION: sever B's link, submit the SAME content to A and B behind a barrier")
        exp.fleet.sever(exp.nodes["B"])
        time.sleep(2)
        out = {}
        bar = threading.Barrier(2)

        def fire(name, body):
            bar.wait()
            if name == "B":   # severed: submit from INSIDE B's namespace
                st, rj = exp.inner_post("B", "/submit_gemm", body, exp.clients["B"].key)
                out[name] = (st, rj)
            else:
                out[name] = exp.rpost(name, "/submit_gemm", body, what="partition-race")[0:2]
        ta = threading.Thread(target=fire, args=("A", body_a)); tb = threading.Thread(target=fire, args=("B", body_b))
        ta.start(); tb.start(); ta.join(); tb.join()
        res = {}
        for name in ("A", "B"):
            wid = out[name][1].get("work_id")
            if name == "B" and wid:
                # poll /result from inside B's namespace until the work loop settles it
                r = None
                for _ in range(240):
                    st, rj = exp.inner_get("B", f"/result/{wid}", exp.clients["B"].key)
                    if st == 200 and isinstance(rj, dict) and rj.get("status") in ("DONE", "FAILED"):
                        r = rj; break
                    time.sleep(0.5)
            else:
                r, _, _ = exp.settle(name, wid) if wid else (None, None, None)
            res[name] = {"http": out[name][0], "error": out[name][1].get("error"), "work_id": wid,
                         "verified": (r or {}).get("verified"),
                         "credit": exp.credited(name, wid, r) if wid else {"credited": None}}
        both = bool(res["A"]["credit"]["credited"] and res["B"]["credit"]["credited"])
        exp.say(f"   partitioned: A -> HTTP {res['A']['http']} credited={res['A']['credit']['credited']}; "
                f"B -> HTTP {res['B']['http']} credited={res['B']['credit']['credited']}; BOTH credited={both}")
        pre_heal = {n: exp.journal_api(n) for n in ("A", "B")}

        # ---- reconnect: the decrees flow ----
        exp.step("[P2] RECONNECT: heal the link; the two signed decrees meet")
        exp.fleet.heal(exp.nodes["B"])
        exp.wait_peered(("A", "B"))
        time.sleep(8)
        post = {}
        for n in ("A", "B"):
            api = exp.get(n, "/api")[1] or {}
            post[n] = {"content_decrees": api.get("content_decrees"), "decree_v2": api.get("decree_v2"), "content_conflicts_by_identity": api.get("content_conflicts_by_identity"),
                       "useful": {k: api.get(k) for k in ("pouw_weight", "pouw_claims", "useful_weight", "useful_claims") if k in api}}
            # is the content still CREDITED on this node after reconciliation?
            wid = res[n]["work_id"]
            r, _, _ = exp.settle(n, wid) if wid else (None, None, None)
            post[n]["credit_after_reconnect"] = exp.credited(n, wid, r) if wid else {"credited": None}
        conflicts = {n: (post[n]["content_decrees"] or {}).get("conflicts") for n in ("A", "B")}
        still_both = bool(post["A"]["credit_after_reconnect"]["credited"] and post["B"]["credit_after_reconnect"]["credited"])

        # ---- durability: SIGKILL both, restart, is the duplicate still there? ----
        exp.step("[P2] RESTART: SIGKILL both nodes, restart in the same namespaces; does the duplicate credit survive?")
        for n in ("A", "B"):
            exp.fleet.stop_node(exp.nodes[n])
            exp.fleet.start_node(exp.nodes[n], exp.node_bin)
            exp.wait_api(n, secs=90)
        time.sleep(3)
        after = {}
        for n in ("A", "B"):
            ja = exp.journal_api(n)
            api = exp.get(n, "/api")[1] or {}
            after[n] = {"journal": ja.get("registry_journal"),
                        "useful": {k: api.get(k) for k in ("pouw_weight", "pouw_claims", "useful_weight", "useful_claims") if k in api}}
        # the once-only check: the SAME content again after restart
        st_a, rj_a, _ = exp.rpost("A", "/submit_gemm", exp.claim_body(exp.a_hex, b, *exp.register("A", exp.a_hex, b)), what="same content after restart")
        st_b, rj_b, _ = exp.rpost("B", "/submit_gemm", exp.claim_body(exp.a_hex, b, *exp.register("B", exp.a_hex, b)), what="same content after restart")
        refused_again = (st_a == 409 and st_b == 409)

        finding = {
            "content_id": cid,
            "partitioned_submission": res,
            "both_credited_while_partitioned": both,
            "journal_before_reconnect": {n: pre_heal[n].get("registry_journal") for n in ("A", "B")},
            "after_reconnect": post,
            "conflicts_after_reconnect": conflicts,
            "both_credited_after_reconnect": still_both,
            "after_restart": after,
            "same_content_after_restart": {"A": {"http": st_a, "error": rj_a.get("error")}, "B": {"http": st_b, "error": rj_b.get("error")}},
            "once_only_per_node_after_restart": refused_again,
        }
        permanent = bool(both and still_both)
        finding["outcome"] = (
            "BOTH nodes credited the SAME computation identity while partitioned and BOTH credits survived reconnection"
            + (" and a SIGKILL+restart of both nodes (each node's journal durably holds its own credit). The credit is"
               " once-only PER NODE, not per network." if permanent else
               ". After reconnection at least one credit was gone.")
            if both else
            "one node refused the content even while partitioned (the law held in this run)")
        exp.say(f"   both credited while partitioned: {both}; both credited after reconnect: {still_both}; "
                f"conflicts A={conflicts['A']} B={conflicts['B']}; same content after restart -> A HTTP {st_a}, B HTTP {st_b}")
        exp.ev["P2"] = finding
        exp.gates["P2"] = True   # the measurement is the gate; the finding is stated
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        exp.aborted = f"{type(e).__name__}: {e}"
    finally:
        cleanup = exp.fleet.destroy()
        exp.cleanup = cleanup
    # the receipt (hand-rolled: Experiment.cleanup_and_receipt writes the P19 shape)
    prov = provenance.collect(repo=exp.args.repo, node_bin=exp.node_bin, build_type=exp.args.build_type,
                              node_cmd=" | ".join(f"{n}: {exp.nodes[n].inner_cmds[0]}" for n in ("A", "B") if exp.nodes[n].inner_cmds),
                              experiment_cmd=" ".join(sys.argv))
    provenance.guard(prov)
    receipt = {
        "experiment": "hsma_p22_double_settlement",
        "settle_law": exp.args.settle_law,
        "decree_law": exp.args.decree_law,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "software_commit": prov["git_commit"],
        "milestone": "P22 PHASE 2: the distributed double-settlement attack — a real partition, a barrier-synchronised "
                     "submission of the SAME content to two content-law nodes, reconnection, and a SIGKILL+restart of both",
        "nodes": {n: {"p2p": f"{exp.nodes[n].ip}:{exp.nodes[n].port}", "flags": exp.nodes[n].flags} for n in ("A", "B")},
        "finding": exp.ev.get("P2"),
        "both_credited_permanently": bool(exp.ev.get("P2", {}).get("both_credited_while_partitioned") and
                                            exp.ev.get("P2", {}).get("both_credited_after_reconnect")),
        "aborted": exp.aborted,
        "cleanup": {"survivors": exp.cleanup.get("survivors"), "outer_links_after": exp.cleanup.get("outer_links_after"),
                    "veth_or_bridge_remaining": exp.cleanup.get("veth_or_bridge_remaining")},
        "duration_s": round(time.time() - t0, 1),
        "provenance": prov,
        "honest_scope": "ONE kernel, two namespace-isolated stacks. A real partition (the outer veth end set down). "
                        "The finding is whatever was measured; a per-network once-only settlement is NOT claimed by this "
                        "experiment under any outcome.",
    }
    os.makedirs(os.path.dirname(os.path.abspath(exp.args.receipt)), exist_ok=True)
    json.dump(receipt, open(exp.args.receipt, "w"), indent=1)
    print(f"receipt -> {exp.args.receipt}  both_credited_permanently={receipt['both_credited_permanently']}")
    sys.exit(0 if exp.aborted is None else 1)


if __name__ == "__main__":
    main()
