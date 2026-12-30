# P21 Stage-1 Source Audits — index

The P21 roadmap's first assignment was a complete audit of the P20 PoUW path with **no code changes until it
was done**. Three independent read-only audits were run against the P20 tree (`15ae936` / production
`855bdd5`), each with its own brief, its own method and its own findings list. They are reproduced here as
written (static reading; line numbers match `15ae936`), because the reviewer should see what the audit found
and judge the fixes against it — not a summary written after the fixes.

| Audit | Scope | Findings | Owned as |
|---|---|---|---|
| `P21_stage1_settlement_audit.md` | the settlement transaction: the state-transition sequence, every registry written, every lock and its order, the durability boundary, failure atomicity, decree publication vs durability, unbounded memory | 1 CRITICAL, 2 HIGH, 4 MEDIUM, 9 LOW | DEF-451 (CRITICAL: the unreachable epoch-completion block), DEF-453 (HIGH: `g_work_done` unbounded), DEF-452 (HIGH: the reopen failure that silently disabled the journal law) |
| `P21_stage1_snapshot_audit.md` | the snapshot (compaction) protocol: the write loop, fsync, link, rename, directory fsync, reopen, the `.prev`/`.tmp` recovery, the chain hashing, the copy's atomicity | 2 HIGH, 3 MEDIUM, 3 LOW | DEF-452 (HIGH: directory fsync never ran on the default path; HIGH: fail-open after a failed reopen; MEDIUM: recovery trusted a torn `.tmp`; MEDIUM: torn-tail truncation best-effort). The copy's non-atomicity is packet Q20. |
| `P21_stage1_identity_audit.md` | every identity on the claim path (fifteen, byte for byte), the P0.3 answer, the decree's replay protection, signature binding and domain separation | 4 HIGH, 4 MEDIUM, 9 LOW, 2 Info | DEF-450 (HIGH: the replay FIFO flushed by junk; HIGH: no epoch; HIGH: the optional signature; MEDIUM: no domain tag), DEF-449 (`docs/CONTENT_IDENTITY_SPEC.md`). The public-seed committee is stated, not fixed. |

Three things the audits got right that the P20 whole-path review had not: the P20 regression (an early
`return` that killed the epoch clock — the P20 review did not read the function's tail), the optional
signature (the P20 gate's forged-decree sender had no vote identity, so the socket-attribution fallback was
never exercised), and the slash-less directory path (the P20 journal test uses a path with a slash).

What the audits raised that P21 **records, not fixes** (packet questions Q20–Q22): the snapshot copy is not
atomic with the journal lock; stake and epoch counters are not journalled; byte identity credits transposed
operands under a new registration; the member shares derive from a public test seed.
