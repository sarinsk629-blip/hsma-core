# HSMA Content Identity Specification (P21, DEF-449)

Status: **normative**. Every identity on the PoUW claim path, stated once, byte for byte. Written from the
P21 identity audit (which found fifteen distinct identities using three integer encodings and two hash
primitives) and pinned by `conformance/test_step86` and the Python mirror in
`examples/pouw_experiment/identity_vectors.py`.

Notation. $\textsf{le}(X)$ is the row-major concatenation of the 32-byte canonical little-endian encodings of
the field elements of $X$. $\textsf{le32}/\textsf{le64}/\textsf{be16}$ are unsigned integers in that byte order.
$H$ is SHA-256 (`digest::sha256`). Tags are ASCII, without a terminator, and are part of the hashed bytes.

---

## 1. The three identities, and the rule

HSMA separates three things that were previously conflated:

| Identity | Answers | Definition | Decides credit? |
|---|---|---|---|
| **Computation identity** `cid` | *Is this exact $(n, A, B)$ already settled?* | §2.3 | **Yes — the only one** |
| **Model identity** `model_cid` | *Which registered weights produced $A$?* | §3 | No (binding only) |
| **Demand identity** `(model_cid, dataset_cid, batch_index)` | *Is this computation eligible under the strict policy?* | §4 | No (eligibility only) |

**The rule (CA-R418, restated as law).** Exactly one identity decides whether a unit of work is credited or
refused as a duplicate: the computation identity `cid`. A model registration, a dataset registration or an
affine parameter cannot manufacture a second credit for the same $(n, A, B)$. The model-bound identity
`cid_v2` (§2.4) is retained for provenance records only and **must not** be consulted by any credit or
refusal decision (it was shadowed by `cid` on the node path since P20; P21 makes that the specification).

---

## 2. Computation identities

### 2.1 Input commitment `ic`

$$\textsf{ic} = H(\textsf{le}(A) \,\|\, \textsf{le}(B))$$

No tag, no length prefix. The boundary between $A$ and $B$ is unambiguous only because $n$ is carried by every
identity that consumes `ic`. Computed over the **canonical** bytes (a non-canonical submission is refused at
parse before `ic` exists). Length of the preimage: $2 n^2 \cdot 32$ bytes.

### 2.2 Result prefix `result32`

$$\textsf{result32} = \textsf{le}(C)[0..32)$$

**Not a digest.** It is the single field element $C_{00} = \sum_k A_{0k}B_{k0}$. The remaining $n^2 - 1$
elements are bound only transitively, through `ic` (since $C$ is a deterministic function of $A, B$ and the
sum-check proves $C = AB$).

### 2.3 Computation identity `cid` (normative)

$$\boxed{\;\textsf{cid} = H(\texttt{"HSMA/POUW/WORK-CONTENT/v1"} \,\|\, \textsf{le32}(n) \,\|\, \textsf{ic})\;}$$

Preimage length 61 bytes. Excludes the work id, the submitter, the node, the epoch, the model and the
dataset. **This is the identity used for duplicate prevention on every settlement path.**

### 2.4 Model-bound identity `cid_v2` (provenance record only)

$$\textsf{cid\_v2} = H(\texttt{"HSMA/POUW/WORK-CONTENT/v2"} \,\|\, \textsf{le32}(n) \,\|\, \textsf{ic} \,\|\, \textsf{model\_cid})$$

Preimage length 93 bytes. Retained for the provenance record. It changes whenever the model registration
changes, including when only the affine parameters ($\gamma, \beta$, which do not enter the GEMM) change — which
is exactly why it must not decide credit. (Pre-P20 it did, and one GEMM could earn one credit per
registration: the DEF-444 critical finding.)

### 2.5 Claim id

$$\textsf{claim\_id} = H(\textsf{le64}(\textsf{work\_id}) \,\|\, \textsf{le64}(n) \,\|\, \textsf{ic} \,\|\, \textsf{result32})$$

Preimage length 80 bytes, no tag. The **work id** is a node-local counter starting at 1, allocated after
admission; it is not namespaced by member or node, so `claim_id` is unique only per node. The claim id is
what the fold absorbs (§5); it names *one settlement event*, not the computation.

> **Known inconsistency (recorded, not fixed in P21):** `n` is encoded le32 in `cid`, le64 in `claim_id` and
> be16 on the decree wire. The three encodings are unambiguous in context and the laws are frozen by receipts;
> a future wire version should unify them. The claim-id law is also implemented three times
> (`verifier.hpp`, `epoch_node.cpp`, `usefulwork.hpp`) with no shared function — a reviewer should diff them.

---

## 3. Model identity

Registration is `POST /register_model` (Sybil-open in the testnet; see §7).

$$\textsf{model\_cid}_{v1} = H(\texttt{"HSMA/POUW/MODEL/v1"} \,\|\, \textsf{le32}(n) \,\|\, \textsf{a\_raw})$$
$$\textsf{model\_cid}_{v2} = H(\texttt{"HSMA/POUW/MODEL/v2"} \,\|\, \textsf{le32}(n) \,\|\, \textsf{a\_raw} \,\|\, \textsf{gamma\_raw} \,\|\, \textsf{beta\_raw})$$

`a_raw` is the weight bytes as submitted. The v2 form adds the per-element affine parameters $\gamma_i \in
[-2^{18}, 2^{18}]$, $\beta_i \in (-2^{26}, 2^{26})$. Registration is idempotent on content for v1.

**The binding check compares weights, not the cid:** `model_binding_ok` recomputes $H(\textsf{le}(A))$ from the
claim's canonical $A$ and compares it to the registered `weights_sha256`. So a claim whose $A$ is not
byte-identical to the registered weights fails binding regardless of which model cid it names.

---

## 4. Demand identity (eligibility, not a digest)

$$\textsf{batch\_cid} = H(\texttt{"HSMA/POUW/BATCH/v1"} \,\|\, \textsf{b\_bytes})$$
$$\textsf{dataset\_cid} = H(\texttt{"HSMA/POUW/DATASET/v1"} \,\|\, \textsf{le32}(n) \,\|\, \textsf{le64}(\textsf{count}) \,\|\, \textsf{batch\_cid}_1 \,\|\cdots\|\, \textsf{batch\_cid}_{\textsf{count}})$$

Eligibility under `--demand-policy strict` is the declared triple `(model_cid, dataset_cid, batch_index)` on
the work record, checked by hash equality at admission **and** re-derived from the verifier-held canonical
bytes at settlement. The default policy is `open`: no model, no dataset, credit on proof alone.

---

## 5. The decree

### 5.1 Bound decree (139 bytes, P20 DEF-445)

$$\textsf{decree} = \textsf{claim\_id}(32) \,\|\, \textsf{le64}(\textsf{work\_id}) \,\|\, \textsf{be16}(n) \,\|\, \texttt{0xC1} \,\|\, \textsf{cid}(32) \,\|\, \textsf{ic}(32) \,\|\, \textsf{result32}(32)$$

The receiver recomputes `claim_id` and `cid` from the carried fields and refuses the decree if either
disagrees. This proves internal consistency; it proves nothing about *who* settled or *whether* it was settled.

### 5.2 Authenticated decree (P21 DEF-450, `--decree-law content-v2`)

The **signed** message is 205 bytes:

$$\textsf{pre} = \texttt{"HSM\_CONTENT\_DECREE\_v2|"}(22) \,\|\, \textsf{be32}(\textsf{epoch}) \,\|\, \textsf{be64}(\textsf{member}) \,\|\, \textsf{tip}(32) \,\|\, \textsf{decree}(139)$$

and the wire form is $\textsf{pre} \,\|\, \sigma(96)$, 301 bytes, where $\sigma$ is the member's BLS partial
signature over $\textsf{pre}$ (the `msscvote::sign_vote` primitive: $\sigma = H_1(\textsf{pre})^{s_j}$).

**Receiver law** (all four before the pairing; any failure drops the decree without folding, marking or
re-gossiping it):

1. the tag is `HSM_CONTENT_DECREE_v2|`;
2. `epoch` equals the receiver's **current** epoch;
3. `tip` equals the receiver's **current** accumulator tip (canonical LE);
4. the decree passes the §5.1 binding and one pairing verifies against the **claimed** member's key.

Under `content-v2` **no unsigned decree is ever attributed.** The P20 transport-identity fallback (attribute
to whichever member the socket once voted as) is closed under both content laws.

**Replay protection is by construction, not by a cache.** A replayed decree from an earlier epoch fails (2); a
replay within the same epoch fails (3) once the receiver has folded anything since; a replay within the same
`(epoch, tip)` marks content that is already marked (a no-op). The P20 256-entry FIFO is retained only as a
re-gossip suppressor and now records **accepted** decrees only (identity audit F1: it used to record every
message before validation, so 256 junk messages flushed every honest fingerprint).

**What the signature does and does not prove.** It proves the decree was produced by a holder of a committee
key share at a named epoch and tip. In the testnet the committee shares derive from a public seed, so the
signature does **not** authenticate a human or an operator; it names a member slot. Sybil resistance of the
committee is outside this specification.

---

## 6. Test vectors

`conformance/test_step86_authenticated_decree.cpp` pins: the exact preimage length (205) and offsets; the
round trip; refusal of wrong tag / short / long / the P20 243-byte form; that flipping any one of (epoch,
member, tip, decree byte, tag, decree type) breaks the signature; that member 2's signature does not verify
as member 1; that a bare-decree signature is not a v2 signature; and that a decree signature is not a vote
signature.

---

## 7. Open items this specification records but does not close

- **Model registration is Sybil-open.** Any client can register unlimited models and datasets. Combined with
  byte-exact identity, the same arithmetic under **transposed** operands ($B^\top A^\top = (AB)^\top$) has a
  different `ic` and is credited again. **MEASURED (P22, DEF-455, not just inferred):** on a strict-policy
  node the honest claim credits 274,625 MACs; the transposed claim then credits **274,625 MACs again** — a
  second full credit for the same $n^3$ products. The other three identity manipulations were REFUSED (409):
  the same weights re-register to the same model cid; a different affine pair is a new model cid but the
  same computation identity; a new or reordered dataset is a new dataset cid but the same computation
  identity. So **1 of 4** manipulations manufactures a second credit. Closing it needs a
  demand-authorisation record (roadmap P2.3), not a similarity threshold.
- **The right to settle is not bound to the content (P22, DEF-460).** Two nodes that cannot hear each
  other both settle the same content; the credit is once-only PER NODE. The opt-in `--settle-law elected`
  makes the right to settle a pure function of the identity and the public committee,
  $\textsf{settler}(\textsf{cid}) = 1 + (\textsf{cid} \bmod n)$, so at most one node can credit a content under
  any partition (measured: two and four nodes all refuse when the election names another seat). It
  requires an explicit `--member-id`; the P1-P21 port-derived id made every fleet node "member 2".
- **Model and dataset registries are not journalled.** After a restart, settled content stays refused but no
  model can bind until re-registered.
- **Work ids are node-local.** Two nodes allocate the same ids; `claim_id` is unique only per node.
- **`cid_v2` is dead weight on the credit path.** It is written and never consulted for refusal; a future
  version should either drop it or bind a model identity stripped of affine parameters.
