# HSMA Core architecture

## Recommended structure

Keep the current header-based C++ core. The node executable coordinates the network, while the
headers define the rules for processing transactions, verifying work and updating the ledger.
This lets the conformance tests exercise the same rules as the node.

The following map groups related code by responsibility. These groups share a process.
Several `libhsma_*` directories describe module boundaries in README files. Most implementations
live in [include/hsma](../include/hsma/). The [CMake configuration](../CMakeLists.txt) defines
the actual build targets.

## Module map

| Responsibility | Main files under include/hsma | Role |
| --- | --- | --- |
| Parameters and arithmetic | `params.hpp`, `fe.hpp`, `transformerops.hpp` | Define constants and reproducible arithmetic. |
| Ledger state | `vault.hpp`, `update.hpp` | Store account state and apply updates. |
| Transactions | `tx.hpp`, `mempool.hpp`, `m2envelope.hpp`, `threshold/` | Check requests and handle encrypted batches. |
| Consensus | `consensus.hpp`, `msscloop.hpp`, `msscvote.hpp` | Sample participants and track agreement. |
| Useful work | `pouw.hpp`, `pouw/`, `usefuldemand.hpp`, `usefulwork.hpp` | Verify calculations, check eligibility and track credit. |
| Epochs and proofs | `epoch.hpp`, `fold.hpp`, `nivc.hpp`, `lightclient.hpp` | Combine updates for a round and provide evidence for verification. |
| Node interfaces | `p2p.hpp`, `explorer.hpp` | Exchange peer messages and serve client requests. |

## Processing a round

The node in [tools/epoch_node.cpp](../tools/epoch_node.cpp) connects two related flows.

1. For encrypted transactions, participants commit to the order of a batch before cooperating
   to reveal its contents. The transaction rules determine which requests can update the ledger.
2. For submitted calculations, the node checks the proof and applies the rules for work credit.
   The network must agree on the round's record before accepted credit can affect sampling
   two rounds later. See [the submission guide](SIMPLE_POST.md) for current limits.

The proof code combines evidence about state changes across the round. A verifier can check
the resulting proof. A client looking up a particular account still needs the relevant state data.

## Placement of new code

- Keep protocol rules independent of HTTP, peer connections and disk access. Pass validated
  inputs into the core. Keep network and storage handling at the node boundary.
- Keep [tools](../tools/) focused on orchestration, diagnostics and command-line interfaces.
  As the node grows, extract handlers by responsibility and reuse existing validation rules.
- Keep optional acceleration in [gpu](../gpu/). Check accelerated results against the CPU
  implementation for the same inputs.
- Change the generator or its inputs when updating [generated](../generated/) headers.
  Keep behavioural tests in [conformance](../conformance/) and end-to-end client examples in
  [examples](../examples/).

For example, a new work eligibility rule belongs with the useful work code. The HTTP handler
should report the decision made there. A conformance case should exercise the rule directly.
