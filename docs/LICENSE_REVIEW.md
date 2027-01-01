# Licence review — MIT today, AGPL for the node proposed

**Status of this document:** a review and a proposal. The repository's licence is **still MIT**
(`LICENSE`). Nothing in this document changes it. It records the checks the proposal needs and the
one step that remains before it can be applied.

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

### 3.1 Contributors' rights

A new licence for the whole work needs the agreement of everyone who holds copyright in it. There
is no contributor licence agreement in this repository (`CONTRIBUTING.md` has no licence clause),
so each contributor keeps the copyright in their own contributions.

| Copyright holder | Commits | Consent needed to relicense |
|---|---|---|
| The project owner (several commit identities, including the agent commits made on the owner's behalf) | 461 of 465 | The owner's own decision |
| **JorgeGBeltre** (pull request #1, commits `f8ab273`, `3a6026b`, `b68bfa5`, `aefc45e`) | 4 | **Yes — not yet given** |

The pull request's changes touch 22 files. They include the node's headers (`explorer.hpp`,
`verifier.hpp`, `mfold.hpp`, `pouw.hpp`, `proofserde.hpp`, `sha256.hpp`, `sumcheck.hpp`, `pcs.hpp`,
`whir.hpp`) and `tools/epoch_node.cpp`, so they cannot be left out of either part of the proposed
split. **This is the open item.** The way forward is one of:

1. the contributor agrees that their contributions may be distributed under the licences in
   section 2 (the text to send is in section 5); or
2. the maintainer replaces the contributor's changes in the affected files with an independent
   implementation, and the contributor's work stays under MIT in the history.

Until one of these happens, the licence cannot be changed for the files the contributor touched.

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

## 4. Steps to apply the proposal

1. Obtain the contributor's agreement (section 3.1), or replace their changes.
2. Add `LICENSES/AGPL-3.0.txt` and keep `LICENSES/MIT.txt`; add an SPDX licence identifier to every
   source file naming its licence.
3. State the split in `LICENSE` and in the README, and add a licence clause to `CONTRIBUTING.md`
   so future contributions carry the file's licence.
4. Add a trademark and name-use policy.
5. Publish the change in a release note that says which versions are under which licence.

## 5. Text for the contributor

> Thank you for pull request #1 — its findings are now part of the main branch. HSMA is reviewing
> its licence and proposes the GNU AGPL v3 for the node software and MIT for the proof library,
> with the boundary listed in `docs/LICENSE_REVIEW.md`. Your contributions touch files in both
> parts. May we distribute your contributions from that pull request under those licences? If you
> prefer, we will leave them under MIT and rework the affected lines instead. Either answer is
> fine; we will not proceed without it.
