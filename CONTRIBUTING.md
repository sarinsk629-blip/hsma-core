# Contributing to HSMA Core

First off, thank you for considering contributing to HSMA Core! It is people like you that will make this protocol a reality.

## Architectural Standards

HSMA is built on a strict adversarial audit discipline. All changes to cryptographic primitives, consensus logic, or economic models **must** correspond to a `DECISIONS.md` ledger entry. 

If you are introducing a new feature or fixing a bug:
1. Ensure the change does not violate existing `static_assert` constraints in `params.hpp`.
2. Ensure the change adheres to the Float-Free Numeric Core (DEC-090).
3. Update the `DECISIONS.md` ledger if the change alters protocol semantics.

## Pull Request Process

1. Ensure any install or build dependencies are removed before the end of the layer when doing a build.
2. Update the `README.md` and `docs/` with details of changes to the interface, if applicable.
3. The conformance suite (`./scripts/gate.sh`) must pass with `GATE GREEN` before a PR will be reviewed.
4. You may merge the Pull Request in once you have the sign-off of one core engineer.

## Licence

Contributions are made under the repository's licences: AGPL-3.0-only for the node program
(`tools/epoch_node.cpp` and the node headers) and MIT for the proof library, verifier, experiments
and tools (see `LICENSE` and `docs/LICENSE_REVIEW.md`). Your copyright stays with you; the MIT
grant of every contribution is preserved in `LICENSES/MIT.txt`.

## Contributor rights and licensing

HSMA is open source permanently. Contributors keep the copyright in their work; the
project may change or split its licences in the future, but only among OSI-approved
open-source licences. No agreement authorises proprietary relicensing.

Before your first merged pull request:

1. accept [`CLA.md`](CLA.md) (say "CLA v1.0-draft accepted" in the PR; the CLA check
   must pass — the agreement grants open-source relicensing rights only);
2. sign every commit per [`DCO.md`](DCO.md) (`git commit -s`);
3. disclose third-party or machine-assisted material in the PR.

Existing contributions are not retroactively bound by the CLA; see
[`docs/LICENSE_REVIEW.md`](docs/LICENSE_REVIEW.md) for how earlier contributions are
handled. Licences in effect: AGPL-3.0-only for the node, MIT for the proof library,
verifier, experiments and tools — see `LICENSE` and `LICENSES/`. The community rules
are in [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
