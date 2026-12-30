# HSMA Settlement Transaction Audit (Stage 1)

Scope: the work-loop settlement path in `tools/epoch_node.cpp` (the `settle_demand_claim` / `settle_claim`
call sites and everything between proof verification and the decree broadcast), the journal append path in
`include/hsma/explorer.hpp` (`registry_journal_open`, `registry_journal_append`, `journal_settle_record`,
`mark_content_remote`, `registry_journal_snapshot`), and the settle primitives in
`include/hsma/usefuldemand.hpp` / `usefulwork.hpp` / `usefulchain.hpp`.

Method: full read of the four files; every claim below was traced to the cited line. Comments were treated
as claims to verify, not as facts. HEAD is commit `855bdd5` (P20). Read-only audit; no repo file was touched.

All paths below are relative to `/home/z/projects/draft-0110051d-88c3-4b31-9c20-8d643a565527/hsma-core/`.
`EN` = `tools/epoch_node.cpp`, `EX` = `include/hsma/explorer.hpp`, `UD` = `include/hsma/usefuldemand.hpp`,
`UW` = `include/hsma/usefulwork.hpp`, `UC` = `include/hsma/usefulchain.hpp`.

---

## 0. Summary of findings (ranked)

| # | Finding | Class | Severity |
|---|---|---|---|
| F1 | `return true;` at EN:918 makes the epoch-completion block (EN:920-970) unreachable. Introduced in HEAD commit `855bdd5`. The ceremony never resets after boot. | CONFIRMED defect | **CRITICAL** |
| F2 | A failed snapshot reopen (EX:736-738) nulls `g_registry_journal` without poisoning; the EN:2048 guard then skips the journal entirely and every later settlement credits memory-only. Double credit after restart. | CONFIRMED defect | **HIGH** |
| F3 | `g_work_done` is never pruned (EN:2199; declared EX:178); each entry holds full A/B/result matrices. | CONFIRMED defect | **HIGH** |
| F4 | Ghost settlement: a crash after the durable record but before the stake deposit / fold leaves a content id that is 409-blocked forever but was never credited or folded. Stake and `g_useful_weight` are not journaled at all, so every restart drops all credit while keeping all dedup marks. | CONFIRMED behaviour / DESIGN QUESTION | MEDIUM |
| F5 | fsync-failure ambiguity: a complete, chain-valid record can persist even when `fsync` reports failure; the claim is refused (`uw = 0`) yet replays as settled. Credit lost, retry gets 409. | PLAUSIBLE risk | MEDIUM |
| F6 | `mark_content_remote` is memory-first / journal-second and keeps the memory mark on journal failure; the T3 refusal mark is lost on restart. Opposite of the settlement path's durable-first law. | PLAUSIBLE risk / DESIGN | MEDIUM |
| F7 | Blocking `send()` to every peer at EN:2191 while `g_work_mutex` is held; accepted sockets have no `SO_SNDTIMEO` (EN:2352). A non-reading peer stalls the main loop and the HTTP thread until the watchdog `_Exit(1)`. | PLAUSIBLE risk | MEDIUM |
| F8 | `handle_decree` return value ignored at EN:2166; the broadcast at EN:2191 proceeds even if the local fold failed. The `self_check` failure path (EN:876-879) does not roll back `chain_push` / `seen_or_add` / `g_entry_seq`. | CONFIRMED defect | LOW-MEDIUM |
| F9 | `g_next_work_id` is restored only by the snapshot record (EX:557-560); plain `JREC_SETTLE` / `JREC_CONTENT` replay never advances it, so work ids repeat across restarts until the first compaction. Contradicts the comment at EX:689. | CONFIRMED defect | LOW-MEDIUM |
| F10 | Snapshot drops `g_content_remote_attr`; that map is write-only anyway (EX:322, 511, 649; never read). | CONFIRMED defect | LOW |
| F11 | Snapshot state copy is not atomic against the journal (three sequential locks EX:669/682/691, none nested). Safe only because every writer is the main thread; the comment at EX:663-665 describes a nesting that does not exist. | PLAUSIBLE (latent) | LOW |
| F12 | Client response carries no settlement outcome; a journal-refused claim is indistinguishable from a credited one. | DESIGN QUESTION | LOW-MEDIUM |
| F13 | Poisoned journal: the tick re-attempts compaction every second forever (EN:1489-1497) and every refused claim still pays the full GEMM + prove before reaching the journal. | PLAUSIBLE risk | LOW |
| F14 | `JREC_SNAPSHOT` replay reads `get64(payload+32)` and computes `len - q` on `size_t` without first proving `len >= 40` (EX:529-531). Underflow / OOB on a chain-valid crafted record. | PLAUSIBLE risk | LOW |
| F15 | Further grow-only structures on or beside the path: `g_useful_settled`, `g_epoch_claims`, `digest_chain*` (all via F1); `g_content_remote_attr`; `g_demand_models` / `g_demand_datasets` (no eviction, full weights retained). | CONFIRMED (F1-gated for three of them) | LOW-MEDIUM |
| F16 | Default `--registry-law volatile` (EX:295): the double-credit-after-restart window is the default configuration. | DESIGN (documented) | note |
| F17 | Unlocked reads of `g_registry_journal` at EN:2048 and EX:630; `++g_content_remote_marked` outside the lock at EX:650. Benign while single-threaded. | PLAUSIBLE (latent) | LOW |
| F18 | `g_stake_reg.deposit` return value ignored (EN:2095): a credit below `min_bond` (50000) burns the content id and folds the decree with no bond. | CONFIRMED (edge) | LOW |
| F19 | Zero-credit verified claims still fold and broadcast a decree (the EN:2143 guard only covers journal refusal); under the content law peers count a false CONFLICT (EN:903). | CONFIRMED | LOW |

No lock-order inversion and no reachable self-deadlock was found (Section 2). The durable-first ordering of
the settlement itself (journal `Ok` before any registry write) is correctly implemented; the defects are
around it, not in it.

---

## 1. The exact settlement state-transition sequence

Threading model (established first, because it decides most of the answers):

- The "work loop" is not a thread. It is a block inside the main `while (true)` select loop, under a
  `lock_guard` on `g_work_mutex` taken at EN:1636 and released at EN:2212. One item per tick (EN:2209).
- The compaction tick (EN:1489-1498) runs earlier in the same main-loop iteration, with no lock held.
- The explorer HTTP server is the only other thread that touches the registries (EN:1454-1457). It takes
  `g_work_mutex` as a leaf only (EX:1503, 1648, 2093, 2256) and never writes a settlement registry.
- `hb_watchdog` (EN:167-189) is a third thread; it only reads two atomics and calls `std::_Exit(1)`.
- Every journal call site is on the main thread: EN:1413 (open), 1492 (snapshot), 2049 (settle record),
  891 (`mark_content_remote`). `g_journal_mutex` therefore has no production contention.

### 1.1 Step list

Legend for (e): **PRE** = before the durable append+fsync, **DURABLE** = the append+fsync itself,
**POST** = after it returned `Ok` (or after the journal block was skipped).

| Step | Line(s) | What happens | Lock held | Phase |
|---|---|---|---|---|
| A0 | EX:1497-1533 | (HTTP thread) duplicate gate: reads `g_content_settled`, `g_content_settled_v2`, `inflight_duplicate`; 409 on hit | `g_work_mutex` | admission |
| A1 | EX:1648-1702 | (HTTP thread) queue-cap check, `wid = g_next_work_id.fetch_add(1)` (EX:1673), push to `g_work_queue` | `g_work_mutex` | admission |
| A2 | EX:1706-1708 | (HTTP thread) response `200 {"work_id":N,"status":"queued","n":n}` | none | admission |
| S1 | EN:1636 | **`g_work_mutex` acquired** (held to EN:2212) | `g_work_mutex` | pickup |
| S2 | EN:1637-1639 | first `QUEUED` item set to `PROCESSING` | work | pickup |
| S3 | EN:1640-1681 | matrices materialised; input commitment re-verified into `w.commitment_checked` (EN:1677) | work | verify |
| S4 | EN:1708-1727 | external-proof mode: `parse_gemm_proof_v2` (1710) then `verify_gemm_v2` (1717) -> `gvok` | work | verify |
| S5 | EN:1735-1750 | recompute mode: `gemm` (1737), `prove_gemm_v2` (1741), `verify_gemm_v2` (1744) -> `gvok` | work | verify |
| S6 | EN:1751-1759 | `g_last_proof_metrics` written | work -> `g_proof_metrics_mutex` (leaf) | verify |
| S7 | EN:1768-1771 | `gvok &&= commitment_checked` (if inputs); `w.status`, `w.verified`, `w.completed_at` written | work | verify |
| S8 | EN:1773-1791 | `w.has_result = true`; `w.result_bytes` serialised | work | verify |
| S9 | EN:1798 | gate: only `w.n > 64` settles | work | classify |
| S10 | EN:1844-1854 | canonical `a_le`/`b_le`; `SettleExtras` built | work | classify |
| S11 | EN:1855-1880 | `edge_check` for a/b; `++g_chain_expired_edges` (1865/1876) | work -> `g_chain_mutex` (leaf) | classify (PRE) |
| S12 | EN:1881-1882 | `zero_rows_ok` | work | classify |
| S13 | EN:1884 | `pcid0 = content_identity(gn, w.ic)` (v1 identity) | work | classify |
| S14 | EN:1890-1903 | strict: `model_binding_ok`, `provenance_ok` re-derived from verifier-held bytes | work -> `g_demand_mutex` (leaf) | classify |
| S15 | EN:1905 | `cid2 = content_identity_v2(gn, w.ic, mc)` | work | classify |
| S16 | EN:1910-1914 | strict: `settle_demand_claim(..., register_state=false, &g_content_settled, &pcid0)` | work | classify (no writes) |
| S16' | UD:338-354 | the checks, in order: proof (338), band `65..256` (339), model bound (340), provenance (341), chain (342), **v1 duplicate** (343), **v2 duplicate** (344), work-id replay (345), shape (350), weight (351-354). The `register_state` block (UD:355-359) is skipped. | | |
| S17 | EN:1915 | `uw = out.macs` | work | classify |
| S18 | EN:1918-1936 | **metrics pre-bumped before durability**: `g_demand_settled_prov` / `g_demand_zero_*` / `g_chain_zero_broken` (1918-1928), `g_chain_edges_settled` (1933), `g_shape_semantic_claims`, `g_shape_semantic_macs` (1935-1936); `settled_counters_bumped = true` (1932) | work | **PRE** |
| S16'' | EN:1961-1971 | open policy: chain-broken -> 0 (1961-1966); else `settle_claim(..., register_state=false)` | work | classify (no writes) |
| S16''' | UW:125-131 | checks: proof (125), band (126), **content duplicate** (128), work-id replay (129), weight (130-131). Write block UW:132-135 skipped. | | |
| S18' | EN:1972 | open policy: `if (uw > 0 && chain_declared) ++g_chain_edges_settled` | work | **PRE** |
| S19 | EN:1999 | gate `if (uw > 0)`; everything below is skipped for a zero-credit claim | work | commit prep |
| S20 | EN:2009-2018 | affine params fetched | work -> `g_demand_mutex` (leaf) | commit prep |
| S21 | EN:2022-2040 | `chain_admission` (UC:915-923: cap on `registry_size >= cap`, quota on `admitted_epoch >= quota_epoch`); refusal counters (2031/2033); if parent absent: `chain_commit_all` (2037), `write_chain = true` | work -> `g_chain_mutex` (leaf) | commit prep |
| S22 | EN:2048 | **`if (explorer::g_registry_journal)`** - unlocked read of the `FILE*`; false in volatile mode and after F2 | work | gate |
| S23 | EN:2049-2051 -> EX:627-640 -> EX:595-624 | `journal_settle_record(pcid, v2|zero, w.id, write_chain, cc, g_chain_epoch)` builds `cid_v1 | cid_v2 | wid | flags | [13 digests | epoch]` (EX:631-638) and calls `registry_journal_append(JREC_SETTLE)` | work -> **`g_journal_mutex`** (EX:596, leaf) | **DURABLE** |
| S23a | EX:597 | `NotOpen` if no `FILE*` | journal | DURABLE |
| S23b | EX:598 | `Poisoned` if poisoned; `++g_journal_failed_appends` | journal | DURABLE |
| S23c | EX:599-604 | record built: `type | len(2) | payload | SHA256(prev_chain | type | len | payload)` | journal | DURABLE |
| S23d | EX:607 | `fwrite` -> `WriteFailed` | journal | DURABLE |
| S23e | EX:608 | `fflush` -> `FlushFailed` | journal | DURABLE |
| S23f | EX:609 | `fsync` -> `SyncFailed` | journal | DURABLE |
| S23g | EX:610-619 | on any failure: `g_journal_poisoned = true`, counter, `g_journal_error`, stderr line, return; **`g_journal_chain` not advanced** | journal | DURABLE |
| S23h | EX:620-622 | on success: `g_journal_chain = next`, `g_journal_bytes += rec.size()`, `++g_journal_records` | journal | DURABLE |
| S24 | EN:2052-2069 | on `js != Ok`: `journal_refused = true`; **metric rollback** (2055-2062) of exactly the S18/S18' bumps; `++g_journal_settle_refused` (2063); log (2064-2067); **`uw = 0`** (2068) | work | **POST (refused)** |
| S25 | EN:2071 | `if (!journal_refused)` - the memory commit | work | **POST** |
| S26 | EN:2073 | **`g_useful_settled[w.id] = uw`** | work | POST |
| S27 | EN:2074 | **`g_content_settled[pcid] = w.id`** | work | POST |
| S28 | EN:2075 | strict: **`g_content_settled_v2[cid2_h] = w.id`** | work | POST |
| S29 | EN:2076-2081 | **`g_chain_commits[pcid] = cc`** (2078), **`g_chain_epochs[pcid] = g_chain_epoch`** (2079), **`++g_chain_admitted_epoch`** (2080) - only if `write_chain` | work -> `g_chain_mutex` (leaf) | POST |
| S30 | EN:2086-2091 | else-branch for `uw == 0`: `++g_chain_ineligible_skipped` | work | n/a |
| S31 | EN:2093 | **`g_useful_weight += uw`** | work | POST |
| S32 | EN:2094 | **`++g_useful_claims`** | work | POST |
| S33 | EN:2095 | **`g_stake_reg.deposit(g_self_member, uw, current_epoch, 1)`** -> `bonds_[member].push_back(Bond{...})` (stake.hpp:47); return value discarded | work | POST |
| S34 | EN:2097 | `apply_stake_voice` -> `g_mssc.self_weight` / `g_mssc.total_weight` (EN:261-269) | work | POST |
| S35 | EN:2143 | `if (!journal_refused_l)` - the decree gate. Note: it is **not** gated on `uw > 0` | work | POST |
| S36 | EN:2144-2152 | `claim_id = SHA256(work_id | n | ic | result[0:32])` | work | POST |
| S37 | EN:2153-2157 | `pl = claim_id | work_id(8) | n(2 BE) | 0xC1` (43 B) | work | POST |
| S38 | EN:2161-2165 | content law: `pl = claim_decree_extend(pl, pcid0, ic, r32)` (139 B, UW:183-195) | work | POST |
| S39 | EN:2166 -> EN:795-918 | **local fold** `handle_decree(pl)` with `from_wire = false`. Inside: `seen_or_add` (799), `chain_push` (839), `g_entry_seq++` (843), `accumulator =` (874), `g_cw` advance (875), `self_check` (876), `decree_count++` (880), `g_acc.digest`/`count` (914-915), `return true` (918). **Return value ignored.** `is_bound_claim` is false so `mark_content_remote` is not called (EN:887). | work | POST |
| S40 | EN:2169 | `g_epoch_claims.push_back(pl)` | work | POST |
| S41 | EN:2177-2195 | content law: BLS sign (2180); **broadcast `DECREE_ENTRY` to every `peer_fds`** (2191); `content_remember` (2194) | work (blocking `send`) | POST |
| S42 | EN:2199 | **`g_work_done[w.id] = w`** (full copy incl. matrices) | work | POST |
| S43 | EN:2200-2203 | erase from `g_work_queue` | work | POST |
| S44 | EN:2209 / 2212 | `break`; scope ends - **`g_work_mutex` released** | none | end |

### 1.2 Checks, in order

1. Shape/commitment: EN:1677 (input commitment), EN:1708-1750 (proof), EN:1768.
2. Band: EN:1798 (`n > 64`) and again UD:339 / UW:126 (`65..256`).
3. Chain edge re-derivation: EN:1855-1880, consumed at UD:342 (strict) or EN:1961 (open).
4. Demand class re-derivation (strict only): EN:1890-1903 -> UD:340-341.
5. Duplicate (content v1): UD:343 (strict), UW:128 (open) - both against `g_content_settled`.
6. Duplicate (content v2, strict only): UD:344 against `g_content_settled_v2`.
7. Duplicate (work id): UD:345 / UW:129 against `g_useful_settled` (per-epoch, in-memory only).
8. Shape law: UD:350-354 / UW:130-131.
9. Chain cap/quota: UC:915-923 via EN:2023-2027 (refuses the chain parent, not the credit).
10. Journal: EX:597-609.

### 1.3 (f) Response to the client

There is no synchronous settlement response. The client received `200 {"work_id","status":"queued"}` at
admission (EX:1706-1708) and must poll `GET /result/N` (EX:2252-2275, under `g_work_mutex`), which returns
`{"work_id","status":"DONE"|"FAILED","verified":true|false[,"result":hex]}`. There is **no field for the
settled amount, the settle reason, or a journal refusal**. A claim whose durable record was refused
(S24) and a claim that earned full credit produce identical `/result` bodies (`DONE`, `verified:true`). The
only signal is the stdout line at EN:2064-2067. (F12.)

---

## 2. Mutexes and acquisition order

| Lock | Declared | Acquired on this path | Nesting |
|---|---|---|---|
| `g_work_mutex` | EX:180 | EN:1636 (outermost, to EN:2212) | outermost |
| `g_proof_metrics_mutex` | EX:780 | EN:1757 | leaf under work |
| `g_chain_mutex` | EX:240 | EN:1855, EN:2022, EN:2077 | leaf under work |
| `g_demand_mutex` | EX:224 | EN:1890, EN:2010 | leaf under work |
| `g_journal_mutex` | EX:303 | EX:596 (reached from EN:2049) | leaf under work |

Other journal-path sites and their locks:

- `mark_content_remote` (EX:644-659): `g_work_mutex` at EX:646 (released at 649), **then**
  `g_journal_mutex` at EX:596 via EX:656. Sequential, not nested. Sole caller EN:891, main thread, with
  no lock held (it is only reached when `from_wire` is true, EN:808, which excludes the own-decree call at
  EN:2166 that runs under `g_work_mutex`).
- `registry_journal_snapshot` (EX:664-744): `g_work_mutex` at EX:669 (released 680), **then**
  `g_chain_mutex` at EX:682 (released 690), **then** `g_journal_mutex` at EX:691 (to the end). Sequential.
  Sole caller EN:1492, main thread, no lock held (it precedes the work-loop block that starts at EN:1635).
- `registry_journal_open` (EX:413-590): `g_journal_mutex` only (EX:414). Sole caller EN:1413 at boot,
  before the explorer thread starts (EN:1454).
- Explorer thread: every lock is a leaf scope - work (EX:1503, 1648, 2093, 2256), model (EX:1243, 1918,
  2067), demand (EX:1313, 1329, 1882, 2026, 2048), chain (EX:1442, 1460, 2204). No nesting.

Effective order: **work -> {proof_metrics | demand | chain | journal}**, with every inner lock a leaf.

- Lock-order inversion: **none found.** No path takes an inner lock and then `g_work_mutex`; no path
  nests demand inside chain or chain inside demand.
- Self-deadlock: **none reachable.** The one hazard is EN:2166 calling `handle_decree` under
  `g_work_mutex`; `handle_decree` would call `mark_content_remote` (which takes `g_work_mutex`,
  non-recursive) if `is_bound_claim` were true. It is false because `from_wire` defaults to false
  (EN:207, EN:2166). The comment at EN:884-886 records that this deadlocked once. The protection is a
  single defaulted argument; nothing structural prevents a future caller from passing `true`.
- `g_work_mutex` is held across `fwrite + fflush + fsync` (EX:607-609) and across the peer broadcast
  (EN:2191). Every HTTP request that touches the queue, the 409 gate, or `/result` waits for both (F7).

---

## 3. Failure atomicity

The settlement's own commit ordering is **durable-first** and correctly so: no settlement registry is
written before EX:620 advances the chain (S26-S29 are after S23h). The pre-bumped metrics at S18/S18' are
the only memory writes that precede durability, and S24 rolls them back exactly.

### 3.1 Point-by-point

| Failure point | Line | In memory afterwards | On disk afterwards | Restart outcome | Double credit? |
|---|---|---|---|---|---|
| `WriteFailed` | EX:607 -> 610-619 | No registry write (S25 skipped); metrics rolled back; `uw = 0`; no fold, no broadcast (S35 gated). `w` still lands in `g_work_done` as `verified:true` (S42). | Possibly a partial record; journal poisoned; chain not advanced. | Partial record -> torn tail dropped (EX:476, 577-583). Content not settled. Retry settles once. | No. |
| `FlushFailed` | EX:608 | same | stdio buffer may hold bytes; poisoned. | same as above, or see F5. | No. |
| `SyncFailed` | EX:609 | same | Data may be fully on disk (F5). | If complete and chain-valid: replay **accepts** it (EX:514-526) -> content marked settled although credit was refused -> credit lost, retry gets 409. | No (loss instead). |
| `Poisoned` | EX:598 | Same as `WriteFailed`; every later settlement refused until restart. | unchanged | as above | No. |
| `NotOpen` | EX:597 | Unreachable from EN:2049 in practice because EN:2048 already checked the pointer on the same thread. If it were returned it is handled as a refusal (correct). | - | - | No. |
| EN:2048 guard false (volatile mode) | EN:2048 | Full memory commit with **no durable record** | nothing | Content unknown -> settles again | **Yes** - the documented volatile law (F16, default). |
| EN:2048 guard false after a failed snapshot reopen | EX:736-738 | Full memory commit with no durable record; `g_journal_poisoned == false`; no metric changes | Snapshot file is intact but lacks these settlements | Content unknown -> settles again | **Yes** (F2). |
| Crash between S23h and S26-S29 | EN:2052 -> 2073 | lost | Record durable | Replay restores `g_content_settled` / `_v2` / `g_chain_commits`. Stake, `g_useful_weight`, the fold and the broadcast never happened and replay does not re-drive them. Content is 409 forever with no credit (F4). | No (loss). |
| Crash between S29 and S33/S39/S41 | EN:2080 -> 2095/2166/2191 | lost | Record durable | Same as above; additionally the decree was never folded, so the credit is absent from the hash chain while present in the dedup registry. | No (loss). |
| Snapshot: `open(tmp)` fails | EX:715-716 | unchanged | unchanged | clean | No. |
| Snapshot: write/fsync fails | EX:717-720 | unchanged; tmp unlinked | unchanged | clean | No. |
| Snapshot: `link(journal, prev)` fails | EX:724-725 | unchanged | rename proceeds; **no `.prev`**; return value ignored | Recovery paths EX:438-441 have nothing to fall back to | No. |
| Snapshot: rename fails | EX:726-730 | unchanged | journal intact; `.prev` now aliases the live journal | clean | No. |
| Snapshot: dir fsync fails | EX:731-735 | unchanged | rename may not be durable; either generation is self-consistent | clean | No. |
| Snapshot: reopen fails | EX:736-738 | **`g_registry_journal == nullptr`**, `g_journal_chain` stale, `g_journal_records` stale, `g_journal_snapshots` not incremented, `g_journal_poisoned == false` | New snapshot installed | See F2 row above | **Yes** (F2). |
| Snapshot refused because poisoned | EX:692 | unchanged | unchanged | Retried every tick; one "REFUSED" line per second (F13) | No. |
| Remote mark append fails | EX:656 -> -1 | `g_content_settled[cid] = CONTENT_REMOTE` **stays** (written at EX:648 before the append) | no `JREC_REMOTE` | Mark gone after restart; content creditable locally although a peer settled it (F6, cross-node). | T3 only. |

### 3.2 Can any failure leave a partially committed state?

- *Journal has the record, memory does not*: only via a crash in the window EN:2052 -> EN:2080 (see
  F4). The replay closes the memory side of the dedup registry but nothing re-drives the economic or
  chain side.
- *Memory has credit, disk does not*: yes, in three situations: volatile mode (by design, default);
  after a failed snapshot reopen (F2, a defect); and the `CONTENT_REMOTE` sentinel after a failed
  `JREC_REMOTE` append (F6, refusal-only). The settlement path itself never produces this.
- *Snapshot inconsistent with the journal it claims to compact*: not reachable today (single writer
  thread) but not prevented by the code (F11).

### 3.3 After crash + restart, can the same work be credited twice?

- Journal mode, healthy, no compaction failure: **no.** `JREC_SETTLE` replay (EX:514-526) restores both
  content identities and the chain commitment; the 409 gate (EX:1509) and the settle-time checks
  (UD:343-344, UW:128) both refuse.
- Journal mode after a failed snapshot reopen (F2): **yes.**
- Volatile mode (the default): **yes**, documented at EX:278-285.
- Cross-node: **yes**, documented (EX:291-294); `mark_content_remote` ordering (F6) widens it.

### 3.4 Can a retry after a failure create a second credit?

No, on the settlement path. A refused record leaves `g_content_settled` untouched (S25 skipped), so a
retry with a fresh work id passes the gate and either settles once (torn/absent record) or is refused
with 409 (record persisted, F5). The dangerous retry is not a client retry but a **process restart after
F2**: the credit exists only in the lost memory.

One more asymmetry worth stating: `g_useful_settled` (work id -> MACs), `g_useful_weight`,
`g_useful_claims` and the whole `StakeRegistry` (stake.hpp:36-132, no serialisation at all) are
in-memory only. The journal makes the **dedup key** durable but not the **credit**. After any restart the
node refuses every content it ever settled and holds zero bond for it.

---

## 4. Is the decree published before the settlement is durable?

Every site that folds or broadcasts a decree on the settlement path, and its guard:

| Site | Line | Action | Guard |
|---|---|---|---|
| Local fold | EN:2166 (`handle_decree(pl)`) | accumulator + digest chain | `!journal_refused_l` (EN:2143). **Guarded.** |
| Audit pool | EN:2169 | `g_epoch_claims.push_back` | same. Guarded. |
| Broadcast | EN:2187-2191 | `DECREE_ENTRY` to all `peer_fds` | same. Guarded. |
| Store-and-forward buffer | EN:2194 (`content_remember`) | replayed to later peers (EN:218-229, called at EN:1313, 1621, 2355) | same. Guarded. |
| Epoch header | EN:747-793 (`gossip_epoch_header`) carries `g_useful_weight`/`g_useful_claims` (EN:785-788) | `EPOCH_HEADER` to all peers | Only called at EN:1396 (boot, weight is 0 after EN:1449) and EN:956 (dead, F1). No live call. |
| Synthetic pulse | EN:1511 | not a claim decree | n/a |
| Wire receive | EN:3092-3097 | fold, remote-mark, re-gossip | signature verified first (EN:3082); re-gossip only if `handle_decree` returned true. |

Findings:

- **No site publishes a claim decree before the durable record** when the journal is open. The
  ordering is: fsync (S23) -> memory commit (S26-S29) -> fold (S39) -> broadcast (S41).
- The guard is `journal_refused_l`, which is only ever set inside `if (explorer::g_registry_journal)`
  (EN:2048-2054). When that guard is false (volatile mode, or after F2) the decree folds and is
  broadcast with no durable record behind it. Under the content law the broadcast makes every peer mark
  the content settled-remotely (EX:644-659) while the originating node may forget it on restart.
- The fold's own result is ignored (EN:2166) and the broadcast at EN:2191 does not depend on it (F8).
  A local fold failure (UNSAT EN:849, rho reject EN:861, duplicate fingerprint EN:799) leaves the
  node's registry credited and its decree absent from the accumulator while peers fold and re-gossip it.
- Under the content law the broadcast happens even for `uw == 0` (F19).

---

## 5. Unbounded memory structures on or beside this path

| Structure | Decl | Grows at | Bounded? | Per-entry cost |
|---|---|---|---|---|
| `g_work_done` | EX:178 | EN:2199 | **Never pruned** (no `erase`/`clear` anywhere) | `A_in` + `B_in` + `result_bytes` = 3 x n^2 x 32 B, plus `C_in`/`proof_blob` in external-proof mode: ~6-8 MB at n=256 |
| `g_useful_settled` | EN:254 | EN:2073 | Cleared only in `reset_epoch_ceremony` (EN:469), which only runs at boot (F1) | ~48 B |
| `g_epoch_claims` | EN:476 | EN:2169 | Cleared only at EN:966 (dead, F1) | 43-139 B |
| `digest_chain`, `digest_chain_fe` | EN:87 | EN:727-728 | Never reset; `g_entry_seq` reset is at EN:961 (dead) | ~64 B |
| `g_content_settled` | EX:191 | EN:2074, EX:648 | Grow-only by design (process-persistent registry); no cap | ~40 B |
| `g_content_settled_v2` | EX:222 | EN:2075 | grow-only by design | ~40 B |
| `g_content_remote_attr` | EX:322 | EX:511, 649 | Grow-only, **never read**, not persisted in the snapshot (F10) | 48 B |
| `g_chain_commits` / `g_chain_epochs` | EX:239, 252 | EN:2078-2079 | Bounded by `g_chain_cap` (default 65536) via UC:918; no expiry by default | ~450 B |
| `g_demand_models`, `g_demand_datasets` | EX:220-221 | EX:1884, 2027 | No eviction; `RegisteredModel` retains full weights | model-sized |
| `bonds_` in `StakeRegistry` | stake.hpp:131 | EN:2095 | One `Bond` per settlement, never consolidated | ~56 B |
| `seen_fps` | EN:734 | EN:739 | FIFO cap 256 | bounded |
| `g_recent_content_decrees` | EN:212 | EN:215 | deque cap 256 | bounded |
| `g_work_queue` | EX:177 | EX:1674 | cap 64 `QUEUED` (EX:1656-1672); `PROCESSING` items are drained one per tick | bounded |

The dominant item is `g_work_done` (F3). It is also copied in full on the verifier tick: EN:1546-1548 and
EN:1577-1587 copy entire `WorkItem`s under `g_work_mutex`. Today that copy happens once per boot because
the pool gate `g_quorum_audited_this_pool` is never reset (EN:1521 vs dead EN:967) - a side effect of F1,
not a mitigation.

---

## 6. Detailed findings

### F1 - CRITICAL - CONFIRMED - epoch completion is dead code (EN:918)

`handle_decree` ends with an unconditional `return true;` at EN:918. The block that follows
(EN:920-970: `if (decree_count >= g_k_entries) { ... ++current_epoch; g_epoch_claims.clear();
g_quorum_audited_this_pool = false; reset_epoch_ceremony(); rotate_dkg(); }`) cannot execute.
`git blame` attributes EN:918 to HEAD commit `855bdd5` (2026-12-30); the diff hunk `@@ -846,6 +915,7 @@`
shows it as a single added line. There is no other trigger: `decree_count >= g_k_entries` appears only at
EN:921, `++current_epoch` only at EN:964 (dead) and EN:1447 (boot), `reset_epoch_ceremony()` only at
EN:968 (dead) and EN:1449 (boot).

Consequences that land on the settlement path:

- `g_useful_settled.clear()` (EN:469) never runs -> the per-epoch work-id map is boot-lifetime.
- `g_stake_reg.tick_epoch(current_epoch)` (EN:470) never runs from here. The only other call is the
  hardcoded `tick_epoch(10); tick_epoch(11)` at EN:1225 (boot) and EN:2747, which fires once per
  distinct member on that member's first signed vote (EN:2745-2748). A bond deposited after the last
  such event stays `BONDING`; `active_weight` returns 0; `apply_stake_voice` returns early (EN:263).
  Bond activation is therefore driven by other members' first votes rather than by epoch progress.
- `g_chain_admitted_epoch = 0` (EN:468) never runs -> the "per-epoch" chain quota (default 4096,
  EX:254) is a boot-lifetime quota; after 4096 admissions every further chain parent is refused with
  `CHAIN_QUOTA_REACHED` until restart. The cap check (UC:918) is size-based and survives restart; the
  quota check does not.
- `g_chain_epoch = current_epoch` (EN:467) is frozen at the boot epoch; every `g_chain_epochs` stamp
  written at EN:2079 and every journal `epoch` field at EN:2051 carry the same value.
- `g_epoch_claims` (EN:476) and `g_quorum_audited_this_pool` (EN:477) are never reset -> the rotating
  verifier and the pool aggregate each run exactly once per process, on the first non-empty pool
  (EN:1520-1521), and never audit later claims.
- `decree_count` never resets, so the synthetic pulse (gated at EN:1502) stops after k decrees while
  claim decrees (EN:2166, ungated) keep folding past `k_entries`.

Fix note: the completion block must not simply be moved above the `return` - EN:2166 calls
`handle_decree` under `g_work_mutex`, and `reset_epoch_ceremony`/`rotate_dkg` were not written to run
under it. Deferring completion to the tick (outside EN:1636-2212) is the safe shape.

### F2 - HIGH - CONFIRMED - failed snapshot reopen silently disables the journal law (EX:736-738)

```
EX:736    std::fclose(g_registry_journal);
EX:737    g_registry_journal = registry_journal_detail::open_append_private(g_registry_journal_path, nullptr);
EX:738    if (!g_registry_journal) { if (why) *why = "cannot reopen the snapshot"; return false; }
```

By this point the snapshot has been fsynced and renamed into place. If the reopen fails (fd exhaustion,
permission change on the directory, a filesystem that refuses `O_APPEND` on the new inode) the handle is
left null and `g_journal_poisoned` is left `false`. The caller prints one line (EN:1497) and moves on.
From then on:

- EN:2048 `if (explorer::g_registry_journal)` is false -> the entire journal block (EN:2048-2070) is
  skipped -> `journal_refused` stays `false` -> S26-S29 commit in memory with no durable record and
  S35 folds and broadcasts the decree.
- EX:651 in `mark_content_remote` is false -> remote marks are memory-only.
- EN:1489 is false -> no further compaction attempts, so the condition is never re-evaluated.
- `/status` (EX:866-868) reports `journal_poisoned=false`; nothing reports a null handle.

On the next restart the snapshot replays without any of the post-failure settlements; the same content
is admitted and credited again. This is precisely the T2 double credit the journal law exists to close,
reintroduced by the journal's own compaction failure path. The fix is to poison on reopen failure (or
keep the pre-rename handle open until the new one is proven).

### F3 - HIGH - CONFIRMED - `g_work_done` grows without bound (EN:2199, EX:178)

Every processed item is copied into `g_work_done` (EN:2199). There is no `erase` or `clear` of this map
anywhere in `tools/` or `include/`. `WorkItem` (EX:97-151) owns `A_in`, `B_in` (`vector<fe>`, n^2 each),
`result_bytes` (n^2 x 32 B), and in external-proof mode `C_in` and `proof_blob`. At n=256 that is
roughly 6-8 MB per entry. Any client can add entries through the submit endpoint. The map is served by
`/result` (EX:2256), `/claim_inputs` (EX:2093) and copied by the verifier tick (EN:1546-1548, 1577-1587).

### F4 - MEDIUM - CONFIRMED behaviour / DESIGN QUESTION - ghost settlements and non-durable credit

Two related facts:

1. The journal records the dedup key only. `g_useful_weight` (EN:2093), `g_useful_claims` (EN:2094),
   the `StakeRegistry` deposit (EN:2095, stake.hpp:47) and the fold (EN:2166) are in-memory and occur
   after the fsync. A process death between EX:620 and EN:2097/2166 - including the watchdog's
   `std::_Exit(1)` (EN:179, 186) - leaves a durable record for a claim that was never credited and
   never folded. After restart the content is refused with 409 and cannot be re-earned. The client,
   told to "retry once the journal is healthy" (EN:2065), cannot.
2. Even on a clean restart the same asymmetry applies to every past settlement: dedup marks return,
   bonds and epoch weight do not. `StakeRegistry` has no serialisation.

This is safe against double credit and unsafe against credit loss. Whether that is acceptable is a
design decision; the journal's own statement ("a settled claim is never acknowledged without its
durable record", EX:305-309) is true but does not cover the converse.

### F5 - MEDIUM - PLAUSIBLE - fsync error with persisted data

On `SyncFailed` (EX:609) the record is treated as absent (chain not advanced, credit refused, EN:2068).
`fsync` can report `EIO` after the data has in fact reached the medium. On replay such a record is
complete and chain-valid and is accepted (EX:490, 514-520). The content is then settled on disk and
refused in memory forever. Same direction for `WriteFailed` where `fwrite` returns short but the bytes
land. No double credit; a silent loss for the client. A prepare/commit pair or a "refused" tombstone
record would close it.

### F6 - MEDIUM - PLAUSIBLE / DESIGN - remote mark ordering (EX:644-659)

`mark_content_remote` writes `g_content_settled[cid] = CONTENT_REMOTE` at EX:648 under `g_work_mutex`,
releases the lock, then appends `JREC_REMOTE` at EX:656. On append failure it returns -1 and **keeps**
the memory mark (documented at EX:642-643). After a restart the mark is gone and the content can be
settled locally although a peer already settled and announced it. The settlement path uses the opposite
(durable-first) order; the remote-mark path should either journal first or record the refusal.

### F7 - MEDIUM - PLAUSIBLE - blocking broadcast under `g_work_mutex` (EN:2191)

`p2p::send_message` (p2p.hpp:219-228) is a blocking `send()` loop. Outbound connections set
`SO_SNDTIMEO = 5s` (p2p.hpp:212-214); **accepted** connections set only `SO_RCVTIMEO` (EN:2352). The
settlement broadcast at EN:2191 runs while `g_work_mutex` is held (EN:1636). An inbound peer that stops
reading blocks the main loop and, through the mutex, every explorer request. `explorer_hb` and
`g_hb_consensus` stop advancing and `hb_watchdog` calls `std::_Exit(1)` after 60-90 s (EN:173-187).
The journal makes the restart safe (Section 3), but a peer can force the crash.

### F8 - LOW-MEDIUM - CONFIRMED - fold result ignored; `self_check` path leaves partial chain state

- EN:2166 discards `handle_decree`'s return. EN:2191 broadcasts regardless.
- EN:876-879: on `cflive::self_check` failure the function returns `false` after `seen_or_add` (799),
  `chain_push` (839), `g_entry_seq++` (843), `accumulator =` (874) and `cflive::advance` (875) have
  already run; nothing is undone, unlike the UNSAT and rho paths (EN:851-853, 863). The payload stays in
  `seen_fps` so it can never be retried.

### F9 - LOW-MEDIUM - CONFIRMED - work ids repeat across restart (EX:514-526, 557-560)

`JREC_SETTLE` carries `wid` (EX:517) but replay never raises `g_next_work_id`; only the snapshot does
(EX:559). With the default `--registry-snapshot-records 100000` (EX:316) the first 99,999 settlements of
each boot are exposed. The comment at EX:689 ("work ids never repeat across a restart") holds only after
a compaction. No double credit results (the content registry is the real guard), but a client polling an
old id receives the new claim's result once that id is reused (EX:2257-2262).

### F10 - LOW - CONFIRMED - `g_content_remote_attr` is write-only and dropped by the snapshot

Written at EX:511 and EX:649; no read anywhere in `include/` or `tools/`. The snapshot serialiser
(EX:668-689) does not include it. DEF-445's "attributable" mark is therefore neither served nor durable.

### F11 - LOW - PLAUSIBLE (latent) - snapshot consistency relies on single-threadedness

EX:663-665 states "Lock order work -> chain -> journal (the journal mutex is ALWAYS last)". The code
takes the three locks sequentially (EX:669, 682, 691), each released before the next, and reads
`g_journal_chain` at EX:694 after the state was copied. A settlement completing between EX:680 and EX:691
would produce a snapshot that claims to compact a tip it does not contain. Unreachable today because
all writers are the main thread; the function is `inline` in a public header with no assertion of that
precondition.

### F12 - LOW-MEDIUM - DESIGN - no settlement outcome in the API (EX:2259-2262)

See Section 1.3.

### F13 - LOW - PLAUSIBLE - poisoned-journal behaviour

- EN:1489-1490 stays true after a refusal at EX:692, so EN:1497 prints once per second.
- The journal check (EN:2048) comes after GEMM + prove + verify (EN:1708-1750); while poisoned every
  claim pays full compute for a guaranteed refusal.

### F14 - LOW - PLAUSIBLE - snapshot replay length check (EX:529-531)

`q = 32; nc = get64(payload + q)` is evaluated before any check that `len >= 40`; the guard
`nc > (len - q) / 40` then computes on `size_t` with `q = 40`. For a record with `len < 40` the
subtraction underflows and the bound check passes. The chain hash has no secret (EX:361-373), so a
crafted file can satisfy EX:490. Requires write access to the journal, which the design places outside
its threat model (EX:283-285); recorded because this parser is the fail-closed boundary.

### F15 - LOW-MEDIUM - CONFIRMED - other grow-only structures

See Section 5. `g_useful_settled`, `g_epoch_claims`, `digest_chain*` are bounded in design by the epoch
and unbounded in fact through F1.

### F16 - note - default law is volatile

`g_registry_law = "volatile"` (EX:295). Everything in Section 3 about durable-first applies only under
`--registry-law journal`; the default node double-credits after restart by construction.

### F17 - LOW - PLAUSIBLE (latent) - unlocked reads

EN:2048 and EX:630 read `g_registry_journal` without `g_journal_mutex`; EX:650 increments
`g_content_remote_marked` outside `g_work_mutex`. Single writer thread today.

### F18 - LOW - CONFIRMED (edge) - ignored `deposit` result (EN:2095)

`StakeRegistry::deposit` rejects `amount < min_bond` (stake.hpp:42-46; `min_bond = 50000`,
stake.hpp:16). With `rows_m` declared, `semantic_macs(m, n)` (UC:939) can be below 50,000
(e.g. `m = 1, n = 65` -> 4,225). The content id is still committed (EN:2074) and the decree still
folds (EN:2166); only the bond is missing.

### F19 - LOW - CONFIRMED - zero-credit claims still fold and broadcast

EN:2143 gates on `journal_refused_l` only. A verified claim with `uw == 0` (e.g. `CHAIN_BROKEN` at
settlement, UD:342) skips EN:1999-2091 entirely and still reaches EN:2166 and, under the content law,
EN:2191. Peers that already hold the content record a `g_content_conflicts` increment (EN:903) for what
is the same settler.

---

## 7. What is correct

For balance, the parts of the transaction that hold up under trace:

- Durable-first ordering of the registry writes (S23 -> S26-S29) with no registry write on any
  `JournalStatus` other than `Ok` (S24/S25).
- Exact rollback of the pre-bumped metrics (S24 mirrors S18/S18' one-for-one).
- Chain hash advances only after a confirmed `fsync` (EX:620), and torn tails are dropped and truncated
  at replay (EX:476, 577-583).
- The decree fold and broadcast are behind the journal result (Section 4).
- Replay restores both content identities and the chain commitment from one record (EX:514-526), and
  `JREC_REMOTE` replay is first-write-wins against a local settlement (EX:505).
- No lock-order inversion; all inner locks are leaves; the own-decree path does not re-enter
  `g_work_mutex` (Section 2).
- Content decrees are bound (UW:183-212) and attributed by a member signature before any remote mark
  (EN:3072-3092).
