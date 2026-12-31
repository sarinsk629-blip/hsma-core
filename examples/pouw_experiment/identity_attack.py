#!/usr/bin/env python3
"""P22 PHASE 3 — the IDENTITY ATTACKS (DEF-455).

The question the external review asked: can a participant manufacture new
eligible work by manipulating model, dataset or input identities? Each attack
settles ONE honest computation for credit, then tries to earn a SECOND credit
for arithmetic that is the same (or trivially related) work under a new
identity. Everything runs on ONE strict-policy node, so the result is
deterministic and is not a race.

  I1  exact resubmit            (the control: must be refused 409)
  I2  transposed operands       B^T A^T = (AB)^T — same n^3 products, new ic
  I3  model re-registration     the same weights under a second model_cid (v1 is
                                 content-addressed, so the cid is unchanged; this
                                 pins that), then the same weights with a
                                 different AFFINE (gamma, beta) pair -> a NEW
                                 model_cid (the DEF-444 shape)
  I4  dataset re-registration   the same batch under a new dataset_cid (a
                                 second batch appended -> new dataset identity)
  I5  batch re-ordering         the same batches in a different order -> a new
                                 dataset_cid
  I6  open-policy control       the DEFAULT policy credits any valid GEMM with
                                 no model/dataset at all (stated, not a gate)

Run inside ONE long-lived command.
"""
import argparse
import json
import os
import sys
import time

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import provenance  # CA-R404
from registry_content_experiment import Experiment, LAWS, N  # noqa: E402
from hsma_inference_settlement_experiment import mat_to_hex  # noqa: E402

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
            self.step("[I0] one namespace-isolated strict-policy node")
            self.fleet.outer_up()
            self.fleet.create_bridge()
            for (name, ip, port, xport, flags, cpu, tsize) in ONE_NODE:
                self.nodes[name] = self.fleet.add_node(rce.IsolatedNode(name, ip, port, xport, flags, cpu, tsize))
            self.fleet.start_node(self.nodes["A"], self.node_bin)
            self.wait_api("A")
            st, j = self.get("A", "/api")
            self.apis["A"] = j if st == 200 else {"error": j}
            from hsma_inference_settlement_experiment import Node
            self.clients["A"] = Node(f"http://{self.nodes['A'].ip}:{self.nodes['A'].xport}")
            self.clients["A"].api_key()
            self.say(f"   node A: policy={self.apis['A'].get('demand_policy')} registry={self.apis['A'].get('registry_law')}")
            time.sleep(2)

    exp = OneNodeExperiment(ap.parse_args())
    exp.aborted = None
    t0 = time.time()
    results = {}

    def attempt(tag, a_hex, b_hex, mcid, dcid, batch_index=0):
        """submit + settle one claim; returns http, error, credited"""
        st, rj, _ = exp.rpost("A", "/submit_gemm", exp.claim_body(a_hex, b_hex, mcid, dcid, {"batch_index": batch_index}), what=tag)
        wid = rj.get("work_id")
        res, _, _ = exp.settle("A", wid) if wid else (None, None, None)
        return {"http": st, "error": rj.get("error"), "work_id": wid,
                "credit": exp.credited("A", wid, res) if wid else {"credited": None}}

    try:
        exp.workload()
        exp.boot()
        b0 = exp.batches["b0"]
        A_int = exp.a_int
        # decode the batch hex to integers (the experiment's own oracle convention)
        from hsma_inference_settlement_experiment import hex_to_mat
        B_mat = np.array(hex_to_mat(b0, N))

        mcid, dcid = exp.register("A", exp.a_hex, b0)
        # ---- I1: the control ----
        exp.step("[I1] the control: the honest claim credits; the EXACT resubmit is refused")
        first = attempt("I1-first", exp.a_hex, b0, mcid, dcid)
        control = attempt("I1-exact-dup", exp.a_hex, b0, mcid, dcid)
        results["I1"] = {"first": first, "exact_resubmit": control,
                         "once_only_holds": bool(first["credit"]["credited"] and control["http"] == 409)}
        exp.say(f"   first credited={first['credit']['credited']}; exact resubmit -> HTTP {control['http']} ({control['error']})")

        # ---- I2: transposed operands ----
        exp.step("[I2] TRANSPOSED OPERANDS: B^T A^T = (A B)^T, the same n^3 products under a new input commitment")
        At = mat_to_hex(np.ascontiguousarray(A_int.T))
        Bt = mat_to_hex(np.ascontiguousarray(B_mat.T))
        mcid_t, dcid_t = exp.register("A", At, Bt)
        tr = attempt("I2-transpose", At, Bt, mcid_t, dcid_t)
        results["I2"] = {"transposed": tr, "second_credit": bool(tr["credit"]["credited"])}
        exp.say(f"   transposed claim -> HTTP {tr['http']} credited={tr['credit']['credited']} "
                f"(settled {tr['credit'].get('settled_macs')} MACs)")

        # ---- I3: model re-registration ----
        exp.step("[I3] MODEL RE-REGISTRATION: the same weights, a new affine (gamma, beta) pair -> a new model_cid")
        st, rj, _ = exp.rpost("A", "/register_model", {"n": N, "weights": exp.a_hex}, what="model-again")
        same_cid = rj.get("model_cid")
        gamma_hex = "".join((1).to_bytes(32, "little").hex() for _ in range(N))
        beta_hex = "".join((0).to_bytes(32, "little").hex() for _ in range(N))
        st2, rj2, _ = exp.rpost("A", "/register_model", {"n": N, "weights": exp.a_hex, "gamma": gamma_hex, "beta": beta_hex}, what="model-affine")
        aff_cid = rj2.get("model_cid")
        # claim the SAME (A, B) under the affine model: a new model_cid, the same GEMM
        aff = attempt("I3-affine-model", exp.a_hex, b0, aff_cid, dcid)
        results["I3"] = {"same_weights_same_cid": same_cid == mcid, "affine_model_cid_differs": aff_cid != mcid,
                         "affine_registration_http": st2, "same_content_under_affine_model": aff,
                         "second_credit": bool(aff["credit"]["credited"])}
        exp.say(f"   same weights -> same cid: {same_cid == mcid}; affine (gamma=1, beta=0) -> new cid: {aff_cid != mcid}; "
                f"the SAME content under the affine model -> HTTP {aff['http']} credited={aff['credit']['credited']}")

        # ---- I4: dataset re-registration ----
        exp.step("[I4] DATASET RE-REGISTRATION: the same batch inside a NEW dataset identity")
        b1 = exp.batches["b1"]
        st3, rj3, _ = exp.rpost("A", "/register_dataset", {"n": N, "batches": [b0, b1]}, what="dataset-2")
        dcid2 = rj3.get("dataset_cid")
        ds = attempt("I4-new-dataset", exp.a_hex, b0, mcid, dcid2, batch_index=0)
        results["I4"] = {"new_dataset_cid_differs": dcid2 != dcid, "same_content_under_new_dataset": ds,
                         "second_credit": bool(ds["credit"]["credited"])}
        exp.say(f"   new dataset cid: {dcid2 != dcid}; the SAME (A, b0) under it -> HTTP {ds['http']} credited={ds['credit']['credited']}")

        # ---- I5: batch re-ordering ----
        st4, rj4, _ = exp.rpost("A", "/register_dataset", {"n": N, "batches": [b1, b0]}, what="dataset-reordered")
        dcid3 = rj4.get("dataset_cid")
        ro = attempt("I5-reordered", exp.a_hex, b0, mcid, dcid3, batch_index=1)
        results["I5"] = {"reordered_dataset_cid_differs": dcid3 != dcid2, "same_content_under_reordered_dataset": ro,
                         "second_credit": bool(ro["credit"]["credited"])}
        exp.say(f"   reordered dataset cid differs from the 2-batch one: {dcid3 != dcid2}; same content -> HTTP {ro['http']} credited={ro['credit']['credited']}")

        total = sum(1 for k in ("I2", "I3", "I4", "I5") if results[k]["second_credit"])
        results["summary"] = {"identity_attacks_earning_a_second_credit": total,
                              "of": 4,
                              "answer": ("NO identity manipulation earned a second credit for the same (n, A, B)" if total == 0 else
                                         f"{total} of 4 identity manipulations earned a SECOND credit (see the fields)")}
        exp.say(f"   identity attacks earning a second credit: {total}/4")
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
        "experiment": "hsma_p22_identity_attacks",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "software_commit": prov["git_commit"],
        "milestone": "P22 PHASE 3: identity manipulation against a strict-policy node — transposed operands, model and "
                     "dataset re-registration, affine parameters, batch re-ordering",
        "results": results,
        "aborted": exp.aborted,
        "cleanup": {"survivors": cleanup.get("survivors"), "outer_links_after": cleanup.get("outer_links_after")},
        "duration_s": round(time.time() - t0, 1),
        "provenance": prov,
        "honest_scope": "ONE strict-policy node on one kernel. The open policy (the default) credits any valid GEMM "
                        "with no model or dataset at all; that is the stated default, not tested here.",
    }
    json.dump(receipt, open(exp.args.receipt, "w"), indent=1)
    print(f"receipt -> {exp.args.receipt}")
    sys.exit(0 if exp.aborted is None else 1)


if __name__ == "__main__":
    main()
