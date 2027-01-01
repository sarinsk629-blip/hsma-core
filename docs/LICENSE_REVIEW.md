# Licence review — MIT today, AGPL for the node proposed

**Status of this document (revised 2027-01-02):** the licence split described here is now IN
EFFECT — `LICENSE` is the GNU AGPL v3 for the node with the component statement, and the MIT text
of every contribution is preserved in `LICENSES/MIT.txt`. The review below records the analysis on
which the change rests, including the corrected answer to the contributor-consent question (the
first version of this document overstated it). This document is an engineering analysis, not legal
advice.

## 1. Where the project stands

`LICENSE` is the MIT licence, "Copyright (c) 2026 HSMA Core Engineering". MIT lets anyone use,
modify, sell and distribute the code, including inside a closed-source product, as long as the
copyright and licence notice are kept. It does not let anyone remove the copyright notice or claim
they wrote the original code.

The question raised: HSMA is meant to become open distributed infrastructure. Under MIT, an
organisation could take the node software, improve it privately, run a modified network and never
publish those improvements.

## 2. The proposal

| Part | Proposed licence | Why |
|---|---|---|
| The node: `tools/epoch_node.cpp` and the headers it is built from (`explorer.hpp`, `consensus.hpp`, `p2p.hpp`, `mempool.hpp`, `epoch.hpp`, `vault.hpp`, `usefulwork.hpp`, `usefuldemand.hpp`, `usefulchain.hpp`, `peersec.hpp`, `lightclient.hpp`, `threshold/`, `g1net.hpp`, `mssc*`) | **AGPL-3.0** | Anyone who runs a modified node as a network service must offer its source to the users of that service. This is the protection the project lacks today. |
| The proof and field library (`fe.hpp`, `poseidon*.hpp`, `sumcheck.hpp`, `pcs.hpp`, `whir.hpp`, `pouw*.hpp`, `proofserde.hpp`, `sha256.hpp`, `pedersen.hpp`, `gkr.hpp`, `nifs.hpp`, `nivc.hpp`, the generated parameter headers) and the independent Python verifier | **MIT** (unchanged) | So proofs and verifiers can be embedded in wallets, exchanges and clients without those becoming AGPL works. MIT code may be included in an AGPL program. |
| Experiments, tools, conformance tests, documentation | MIT (unchanged) | — |

The exact boundary is the maintainers' decision; the table is a starting point. AGPL does not stop
anyone from implementing the published protocol independently, and it does not protect the HSMA
name or logo — that needs a trademark policy, which is a separate step.

## 3. The checks

### 3.1 Contributors' rights — the corrected analysis

The first version of this document said the contributor's consent was required before any
relicensing. That was too absolute. Three different questions have to be kept apart.

**(a) Copyright ownership.** Each contributor keeps the copyright in their own commits. Nothing
here changes ownership; no claim of authorship over the contributor's work is made.

**(b) Relicensing a contribution EXCLUSIVELY.** The project may NOT offer the contributor's code
under AGPL-3.0 alone — that is, strip his MIT grant — without his agreement. An MIT grant, once
given, is not withdrawn for copies already received, and GitHub's Terms of Service (section D.6,
"inbound = outbound") gave users of this repository an MIT licence on the repository's content
when the contributions were made.

**(c) Distributing the COMBINED work under AGPL while preserving the original MIT notices.** This
is permitted and is what HSMA has done. The owner holds copyright in their own contributions
(461 of 465 commits) and may license them under AGPL-3.0. The contributor's MIT-licensed code may
be included in an AGPL work (MIT is compatible with the GNU licences). The result is a combined
work offered under AGPL-3.0 whose MIT-licensed portions keep their MIT grant: the recipient can
still take those portions and use them under MIT. The requirements are to preserve the MIT
copyright notice and licence text — done: `LICENSES/MIT.txt` carries the original text and
copyright line, and the licence statement in `LICENSE` section 3 says the MIT grant of every
contribution remains in force.

**Conclusion.** The contributor's separate agreement is NOT a prerequisite for distributing the
combined node under AGPL-3.0 with the MIT notices preserved; his existing MIT grant already lets
the project redistribute his code under other terms provided his notice stays. His consent would
become necessary only to relicense his contributions exclusively under AGPL, to remove his MIT
notice, or to impose a future contributor licence agreement on him. Asking for his agreement is
nevertheless good practice, and the invitation stands in section 5.

The boundary between the AGPL node and the MIT library is by FILE PATH and is stated in
`LICENSE` (sections 1 and 2). The contributor's files land on both sides (`whir.hpp`, `pcs.hpp`,
`sumcheck.hpp`, `sha256.hpp`, `pouw.hpp`, `proofserde.hpp` are MIT library files; `explorer.hpp`,
`verifier.hpp` and `tools/epoch_node.cpp` are AGPL node files); his MIT grant is preserved on
every one of them through `LICENSES/MIT.txt` regardless of side.

### 3.2 Third-party code

| Component | Licence | Location | Compatible with AGPL-3.0? |
|---|---|---|---|
| ark-bls12-377 0.6.0 | MIT OR Apache-2.0 | `third_party/ark-bls12-377/` | Yes |
| pairing 0.23.0 | MIT OR Apache-2.0 | `third_party/pairing/` | Yes |
| py_ecc 8.0.0 | MIT | `third_party/pyecc/` | Yes |

None of these is compiled into the node (`CMakeLists.txt` does not reference `third_party/`); they
are reference material. Their copyright and licence notices must be kept. The experiments use
numpy (BSD) and are not distributed with the node.

No GNU GPL, LGPL or AGPL code was found in the repository, so there is no copyleft obligation
today and none that would conflict with the proposal.

### 3.3 Compatibility and effect

- MIT code can be included in an AGPL-3.0 program, so the library can stay MIT under an AGPL node.
- Changing the licence does not withdraw the MIT permissions already granted for the releases
  published so far: those versions remain available under MIT forever. Only later versions would
  carry the new licence.
- Commercial use remains allowed under AGPL. The obligation is to publish the source of modified
  versions, including those run as a network service.

## 4. Application (2027-01-02)

1. ~~Obtain the contributor's agreement~~ — superseded by the analysis in 3.1: not a prerequisite.
2. ~~Add the AGPL text~~ — done: `LICENSE` now carries the component statement and the AGPL-3.0
   text; the original MIT text is preserved as `LICENSES/MIT.txt`.
3. ~~State the split and add a licence clause to `CONTRIBUTING.md`~~ — done (README licence
   section; CONTRIBUTING licence clause).
4. Add a trademark and name-use policy — **open** (the HSMA name and logo are not covered by
   either licence).
5. Publish a release note saying which versions are under which licence: versions up to and
   including the `96ace09` commit are MIT-only; from the licence change of 2027-01-02 the node is
   AGPL-3.0-only and the library keeps its MIT grant. Per-file SPDX identifiers remain an option
   if the file-level boundary ever needs to be machine-readable.

## 5. Note to the contributor (informational, no longer a blocker)

> Thank you for pull request #1 — its findings are part of the main branch. HSMA has adopted a
> licence split: the node is now GNU AGPL v3 and the proof library stays MIT
> (`docs/LICENSE_REVIEW.md`). Your MIT grant and copyright notices are preserved unchanged in
> `LICENSES/MIT.txt`; your work can still be used under MIT as before, and nothing about your
> authorship changes. If you would like your contributions handled differently, tell us and we
> will work it out.

## 6. The Contributor Rights and Open-Source Licensing Framework (PROPOSED — on the `licence/policy-framework` branch, not merged)

**Policy:** HSMA remains open source permanently. Contributors retain ownership of their
original work. The project may change or split its licences in the future, but only among
OSI-approved, unmodified open-source licences. No contributor agreement authorises
proprietary or exclusive commercial relicensing. **Open-source-only is not
non-commercial** — AGPL, GPL and MIT all allow commercial use; what the policy forbids is
granting proprietary relicensing rights over contributors' work.

### 6.1 Component table

| Component | Licence in effect (2027-01-02) | Future licence policy |
|---|---|---|
| Core node and network | AGPL-3.0-only | OSI-approved licences only |
| Proof and cryptographic library | MIT (grant preserved for every contribution) | OSI-approved licences only |
| Python reference verifier | MIT | OSI-approved licences only |
| Documentation | to be finalised — CC BY 4.0 proposed (`LICENSES/CC-BY-4.0.txt` staged) | OSI/CC approved licences only |
| Tests, tools and experiments | MIT | OSI-approved licences only |

A file used by both the node and the library needs a per-file decision at change time;
the default is the node's licence for files the node cannot build without.

### 6.2 The mechanism: a narrowly scoped CLA, not copyright assignment

A DCO (`DCO.md`, adopted) confirms provenance only — it gives the project no
relicensing rights. A CLA (`CLA.md`, DRAFT, legal review pending) gives HSMA the right
to license contributions under any future OSI-approved licence while the contributor
keeps copyright. No copyright assignment; no proprietary relicensing; acceptance is
recorded by a CLA check on the pull request before merge; it is never applied
retroactively — earlier contributions (pull request #1) stay under the analysis in
section 3.1.

### 6.3 Files introduced on the branch

`CLA.md` (v1.0-draft, for legal review), `DCO.md` (the standard DCO 1.1 plus the
sign-off rule), `CODE_OF_CONDUCT.md`, `NOTICE` (third-party copyright and attribution),
`LICENSES/CC-BY-4.0.txt` (staged for the documentation licence), the pull-request
template with the contributor declarations, and the licence section of
`CONTRIBUTING.md`. `LICENSE` is unchanged on this branch.

### 6.4 Implementation order

| Priority | Action | Status |
|---|---|---|
| 1 | Component-by-component licensing | done (`LICENSE` sections 1–2; this document's table) |
| 2 | Legal review of `CLA.md` | open — required before the CLA is put into effect |
| 3 | The MIT → AGPL transition for the node | done 2027-01-02 (section 3.1 and `LICENSE`) |
| 4 | CLA acceptance in the pull-request workflow | staged (`PULL_REQUEST_TEMPLATE.md`); a CLA bot is the intended mechanism |
| 5 | README and `CONTRIBUTING.md` | done on the branch |
| 6 | Announce the policy to contributors | open — after the merge and the legal review |
