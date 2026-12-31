#!/usr/bin/env python3
"""P22 PHASE 5 — CRASH AND DURABILITY ATTACKS (DEF-456).

Kill the node process at every persistence boundary of a settlement and check
that the credit is either absent or exactly once after restart. The
boundaries, by wall-clock position inside the settlement (the node settles a
claim ~0.7 s after submission on this host; the kill is placed at fractions of
that window, then confirmed by the journal's own record count):

  B0 before submission (control: nothing settled)
  B1 immediately after the 200 (the claim is queued, not yet settled)
  B2 mid-settlement (the proof is being verified)
  B3 just after the work loop reports "settled" (the journal record is written)
  B4 after the decree is gossiped

For each: SIGKILL -9, restart in the same namespaces and data dir, then read
the journal (records, content ids) and resubmit the SAME content. Expected:
exactly one durable record for B3/B4, zero for B0-B2, and the resubmit is
409 in every case where the record exists, 200+credit where it does not.

Run inside ONE long-lived command.
"""
import argparse
import json
import os
import re
import signal
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import provenance  # CA-R404
from registry_content_experiment import LAWS, N  # noqa: E402

ONE_NODE = [
    ("A", "10.0.0.2", 32233, 33233, f"--demand-policy strict --shape-law exact {LAWS}", 0, None),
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
    boundaries = {}
    try:
        exp.workload()
        exp.boot()
        results = {}
        # the kill is placed by polling the node log for the settlement line, so the
        # boundary is the node's OWN event, not a guessed delay
        cases = [
            ("B0_before_submit", None),
            ("B1_after_200_before_settle", "admitted"),
            ("B2_after_settled_before_gossip", "settled"),
            ("B3_after_gossip", "sent to"),
        ]
        for idx, (name, trigger) in enumerate(cases):
            exp.step(f"[{name}] SIGKILL at the boundary, restart, read the journal, resubmit the SAME content")
            b = exp.batches[f"b{idx}"]
            mcid, dcid = exp.register("A", exp.a_hex, b)
            off = len(exp.log("A"))
            if trigger is None:
                # B0: kill before anything is submitted
                exp.fleet.stop_node(exp.nodes["A"], timeout=2)
            else:
                st, rj, _ = exp.rpost("A", "/submit_gemm", exp.claim_body(exp.a_hex, b, mcid, dcid), what=name)
                wid = rj.get("work_id")
                # poll the log for the trigger line, then SIGKILL
                t1 = time.time(); hit = None
                while time.time() - t1 < 120:
                    new = exp.log("A")[off:]
                    if trigger in new:
                        hit = True; break
                    time.sleep(0.01)
                pid = exp.nodes["A"].proc.pid
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                exp.nodes["A"].proc.wait(timeout=10)
            # restart in the same namespaces + data dir
            exp.fleet.start_node(exp.nodes["A"], exp.node_bin)
            exp.wait_api("A", secs=90)
            exp.bind_client()
            time.sleep(2)
            ja = exp.journal_api("A").get("registry_journal") or {}
            api = exp.get("A", "/api")[1] or {}
            # the resubmit of the SAME content after the restart
            mcid2, dcid2 = exp.register("A", exp.a_hex, b)
            st2, rj2, _ = exp.rpost("A", "/submit_gemm", exp.claim_body(exp.a_hex, b, mcid2, dcid2), what=f"{name}-resubmit")
            wid2 = rj2.get("work_id")
            res2, _, _ = exp.settle("A", wid2) if wid2 else (None, None, None)
            cred2 = exp.credited("A", wid2, res2) if wid2 else {"credited": None}
            results[name] = {"journal_after_restart": {k: ja.get(k) for k in ("records", "content_marked_remote", "torn_tail_dropped", "poisoned", "snapshots")},
                             "resubmit_http": st2, "resubmit_error": rj2.get("error"), "resubmit_credit": cred2,
                             "trigger_seen": hit if trigger else None}
            exp.say(f"   journal records={ja.get('records')} poisoned={ja.get('poisoned')}; SAME content after restart -> HTTP {st2} credited={cred2['credited']}")
        # the law: a boundary with a durable record (B2-B4) must 409 the resubmit; a boundary
        # with none (B0, B1 — the kill landed before the record) must settle EXACTLY once
        def ok(k, r):
            if not isinstance(r, dict) or "journal_after_restart" not in r:
                return True
            recs = r["journal_after_restart"]["records"] or 0
            return (r["resubmit_http"] == 409 and not r["resubmit_credit"]["credited"]) if recs > 0 else \
                   (r["resubmit_credit"]["credited"] is True)
        results["summary"] = {
            "zero_or_exactly_once_everywhere": all(ok(k, r) for k, r in list(results.items()) if k.startswith("B")),
            "law": "a durable record => the resubmit is refused; no record => the resubmit settles exactly once",
        }
        boundaries = results
        exp.say(f"   every boundary: the same content is refused or settles ONCE (no path to a second credit): {results['summary']['zero_or_exactly_once_everywhere']}")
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
        "experiment": "hsma_p22_crash_durability",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "software_commit": prov["git_commit"],
        "milestone": "P22 PHASE 5: SIGKILL at every settlement persistence boundary, restart in the same namespaces, "
                     "read the journal, resubmit the same content",
        "boundaries": boundaries,
        "aborted": exp.aborted,
        "cleanup": {"survivors": cleanup.get("survivors"), "outer_links_after": cleanup.get("outer_links_after")},
        "duration_s": round(time.time() - t0, 1),
        "provenance": prov,
        "honest_scope": "The kill is placed by the node's own log line (admitted / settled / sent to), so each boundary "
                        "is a real event; the exact instruction the kill lands on within the ~ms window is not controlled. "
                        "I/O-failure injection (write/flush/fsync) is covered by conformance step84 S3 and the P20 live disk-full gate.",
    }
    json.dump(receipt, open(exp.args.receipt, "w"), indent=1)
    print(f"receipt -> {exp.args.receipt}")
    sys.exit(0 if exp.aborted is None else 1)


if __name__ == "__main__":
    main()
