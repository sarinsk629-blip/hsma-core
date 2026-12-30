# Stage 1 audit — Journal SNAPSHOT (compaction) and CRASH-DURABILITY

Auditor role: independent storage-durability audit (read-only; no repo file was modified).
Repo: `/home/z/projects/draft-0110051d-88c3-4b31-9c20-8d643a565527/hsma-core`
Primary file: `include/hsma/explorer.hpp` (journal: lines 271-744)
Callers: `tools/epoch_node.cpp` (boot 1410-1421, compaction tick 1489-1498, settlement 1636/2048-2082, remote mark 891)
Test: `conformance/test_step84_journal_durability.cpp`

Method: (a) full read-through trace of every write/fsync/rename/link/close/reopen in the snapshot, append, replay and boot-recovery paths; (b) an empirical harness compiled in `/tmp/hsma_audit_harness/harness.cpp` against the repo headers (include-only, writes only under `/tmp/hsma_audit_harness/run/`), whose output is reproduced in Appendix A. Every finding labelled CONFIRMED was either reproduced by the harness or traced line-by-line with the exact quoted code (and says which).

**Revision audited: commit `15ae936` ("P20 evidence: thirteen receipts regenerated ...", 2026-12-30 23:11 +0800).** All `file:line` references below were verified against `git show HEAD:...` and match that commit exactly (the harness ran against this text at 00:08-00:10). **The working tree was then modified by a concurrent process at 00:13:04 (`include/hsma/explorer.hpp`) and 00:13:18 (`tools/epoch_node.cpp`)** — uncommitted edits labelled "P21 (DEF-452)" that change the snapshot I/O block. This auditor modified no repo file. Section 10 records, without re-auditing, which findings that in-progress edit appears to address and one regression it introduces; the body of this report describes commit `15ae936`.

Severity scale: critical > high > medium > low. Classes: CONFIRMED defect (traced and/or reproduced), PLAUSIBLE risk (depends on an environmental trigger not reproduced), DESIGN QUESTION (a deliberate-looking trade-off that should be owned explicitly).

---

## 0. Executive summary

| # | Finding | Class | Severity |
|---|---|---|---|
| F1 | The directory fsync after the snapshot rename is **silently skipped for the node's default journal path** (`settled_registry.jnl`, no slash): `substr(0, npos)` returns the whole path, `open(path, O_DIRECTORY)` fails with ENOTDIR, the failure is ignored. A crash before the rename becomes durable leaves the OLD journal live and the new one (snapshot + every post-compaction fsync'd record) stranded as `.tmp`, which recovery ignores. Post-compaction settlements are forgotten -> restart double-credit. | CONFIRMED (traced + ENOTDIR reproduced) | high |
| F2 | A failed **reopen after the snapshot** leaves `g_registry_journal == nullptr`; the settlement caller guards on that pointer and **credits without any durable record** (fail-open), and never retries compaction. | CONFIRMED (traced) | high |
| F3 | Boot recovery **prefers `.tmp` over `.prev` without validating it**: a torn `.tmp` next to a good `.prev` makes the node truncate the torn file to 0 bytes and **boot with an empty registry**; a hash-corrupt `.tmp` makes it **refuse to boot** although `.prev` is good. | CONFIRMED (reproduced, H3 c4/c5) | medium |
| F4 | The snapshot's registry copy is **not atomic with the journal lock** (work and chain mutexes are released before `g_journal_mutex` is taken). A settlement landing in between is fsync'd into the file that becomes `.prev` and is absent from the live journal. Reproduced at the library level (272 of 148,364 acknowledged settlements lost). **Latent in the node today only because both callers run on the main thread.** | CONFIRMED at library level (reproduced, H8); latent in node | medium |
| F5 | The boot-time **torn-tail truncation is best-effort**: `fopen("r+b")`/`ftruncate` failures are ignored (and the error string is cleared on failure), yet appends resume with O_APPEND after the garbage. Every record appended after an untruncated torn tail is discarded on the next replay. | CONFIRMED consequence (reproduced, H6); trigger traced | medium |
| F6 | Replay reads the whole file with `fread` and never checks `ferror`; a read error is indistinguishable from EOF, is classified as a torn tail, and the file is **truncated to the readable prefix**. | PLAUSIBLE (traced) | medium-low |
| F7 | Remote-mark **attribution** (`g_content_remote_attr`, DEF-445: who/when/which decree) is durable in incremental `JREC_REMOTE` records but **omitted from the snapshot payload**; it is lost at the first compaction + restart. | CONFIRMED (reproduced, H4) | low |
| F8 | `g_next_work_id` is restored from a snapshot only; replaying incremental `JREC_SETTLE` records does not advance it, so work ids repeat across a restart until the first compaction. | CONFIRMED (reproduced, H5) | low |
| F9 | Snapshot `write()` is a **single call, no short-write loop, no EINTR retry**; a snapshot over ~2 GiB can never be written. | CONFIRMED (traced) | low |
| F10 | No EINTR handling on any fsync/write/link/rename/open/close/ftruncate. On `fsync` in the append path a spurious EINTR poisons the journal (fail-closed, availability loss). | CONFIRMED (traced) | low |
| F11 | `link()` return value ignored; `unlink(prev)` ignored -> `.prev` may be silently absent or stale. | CONFIRMED (traced) | low |
| F12 | The boot-time truncation is not fsync'd before appends resume; the journal's directory entry is never fsync'd on first creation. | PLAUSIBLE (traced) | low |
| F13 | Chain continuity across compactions is **unverified**: the snapshot hashes from the zero tip; `prev_tip` is written but never read; a snapshot record is accepted at any position. | DESIGN QUESTION | medium-low |
| F14 | A trailing record with a complete-length footprint but a bad hash refuses the boot rather than being dropped as torn. | DESIGN QUESTION (reproduced, H7) | low |
| F15 | Replay of the snapshot payload has unsigned-underflow bounds checks (`len - q`) reachable with a hash-valid crafted file (out-of-band write access). | PLAUSIBLE (traced) | low |
| F16 | The stake ledger (`econ::StakeRegistry`) is not persisted anywhere; the journal persists the refusal side of a credit (content registry) but not the credit side. | DESIGN QUESTION (traced) | medium (out of journal scope) |
| F17 | "Journal missing" is inferred from any `fopen` failure (not ENOENT specifically); a transient failure with a stale `.tmp` present would rename the stale file over the live journal. | PLAUSIBLE (traced) | low |

Positive findings (verified, not defects): the snapshot tmp file is fsync'd before the rename; the rename is a single atomic `rename(2)`; `.prev` is a hard link made before the replace (verified same inode, byte-identical content); appends are `fwrite` (count checked) -> `fflush` (checked) -> `fsync` (checked), and the running hash advances only after a confirmed sync; a torn tail (short header, short body, zero-filled) is detected and dropped, never accepted; the journal is opened `O_APPEND`, created `0600` (plus `fchmod`), and non-regular files are refused.

---

## 1. The exact snapshot write protocol (Q1)

Function: `registry_journal_snapshot(std::string* why)` — `include/hsma/explorer.hpp:664-744`. Caller: the 1-second main-loop tick, `tools/epoch_node.cpp:1489-1498`, gated by `g_journal_records >= g_registry_snapshot_records` (default 100000, `explorer.hpp:316`).

| Step | Lines | Action | Return checked? | On failure |
|---|---|---|---|---|
| 1 | 668-680 | `lock_guard lw(g_work_mutex)`; serialise `g_content_settled` then `g_content_settled_v2` into `state`. **Lock released at 680.** | n/a | n/a |
| 2 | 681-690 | `lock_guard lc(g_chain_mutex)`; serialise `g_chain_commits` (+ `g_chain_epochs`, 0 when absent) and `g_next_work_id`. **Lock released at 690.** | n/a | n/a |
| 3 | 691 | `lock_guard lj(g_journal_mutex)` — held to the end of the function. | n/a | n/a |
| 4 | 692 | Guard: `if (!g_registry_journal \|\| g_journal_poisoned) return false` | yes | "journal not open or poisoned"; no I/O performed |
| 5 | 693-695 | `pl = g_journal_chain (32) \|\| state` — the compacted tip rides inside the payload. | n/a | n/a |
| 6 | 700-713 | `h = SHA256(0^32 \|\| 0x05 \|\| FF FF \|\| le32(len) \|\| pl)`; record = `05 FF FF le32(len) pl h` | n/a | n/a |
| 7 | 714-716 | `open(tmp, O_WRONLY\|O_CREAT\|O_TRUNC, 0600)` | **yes** | "cannot create snapshot"; journal untouched, still open (safe) |
| 8 | 717 | **one** `write(fd, out.data(), out.size()) == (ssize_t)out.size()` | short write detected; **no retry loop, no EINTR handling** | goto step 11 |
| 9 | 718 | `fsync(fd)` | yes | goto step 11 |
| 10 | 719 | `close(fd)` | **ignored** | — (data already fsync'd; benign) |
| 11 | 720 | failure path: `unlink(tmp)` (ignored); return false | — | journal untouched, still open (safe) |
| 12 | 723-724 | `unlink(prev)` | **ignored** | if this fails for a reason other than ENOENT, the next `link` fails with EEXIST and `.prev` stays **stale** |
| 13 | 725 | `(void)::link(journal, prev)` | **ignored (explicit `(void)`)** | `.prev` silently absent (e.g. EPERM on filesystems without hard links, EMLINK, ENOSPC) |
| 14 | 726-730 | `rename(tmp, journal)` — single atomic replace | yes | "cannot install the snapshot"; `unlink(tmp)` (ignored); return false; the journal is the old file, still open (safe), but `.prev` may already be gone from step 12 |
| 15 | 731-735 | `dir = path.substr(0, path.find_last_of('/'))`; `dfd = open(dir, O_RDONLY\|O_DIRECTORY)`; `fsync(dfd)`; `close(dfd)` | **all ignored** | **see F1: for a slash-less path `dir == path`, `open` fails ENOTDIR, no directory fsync happens, nothing is logged** |
| 16 | 736 | `fclose(g_registry_journal)` (old handle, now `.prev`) | **ignored** | — |
| 17 | 737-738 | `g_registry_journal = open_append_private(path)` (`O_WRONLY\|O_APPEND\|O_CREAT, 0600` + `fchmod` + `fdopen("ab")`) | yes | returns false with `g_registry_journal == nullptr` -> **F2** |
| 18 | 739-743 | in-memory: `g_journal_chain = h; g_journal_bytes = out.size(); g_journal_records = 1; ++g_journal_snapshots` | n/a | n/a |

Quoted code for the critical steps (explorer.hpp:714-738):

```cpp
    const std::string tmp = g_registry_journal_path + ".tmp";
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) { if (why) *why = std::string("cannot create snapshot: ") + std::strerror(errno); return false; }
    bool wok = ::write(fd, out.data(), out.size()) == (ssize_t)out.size();
    if (wok) wok = ::fsync(fd) == 0;
    ::close(fd);
    if (!wok) { ::unlink(tmp.c_str()); if (why) *why = "snapshot write/sync failed"; return false; }
    // ONE atomic replace: rename(tmp, journal) is atomic on POSIX; the old generation is
    // kept as .prev through a hard link made BEFORE the replace (never a two-rename window)
    const std::string prev = g_registry_journal_path + ".prev";
    ::unlink(prev.c_str());
    (void)::link(g_registry_journal_path.c_str(), prev.c_str());
    if (::rename(tmp.c_str(), g_registry_journal_path.c_str()) != 0) {
        if (why) *why = std::string("cannot install the snapshot: ") + std::strerror(errno);
        ::unlink(tmp.c_str());
        return false;
    }
    {   // the directory entry must be durable too
        const std::string dir = g_registry_journal_path.substr(0, g_registry_journal_path.find_last_of('/'));
        const int dfd = ::open(dir.empty() ? "." : dir.c_str(), O_RDONLY | O_DIRECTORY);
        if (dfd >= 0) { (void)::fsync(dfd); ::close(dfd); }
    }
    std::fclose(g_registry_journal);
    g_registry_journal = registry_journal_detail::open_append_private(g_registry_journal_path, nullptr);
    if (!g_registry_journal) { if (why) *why = "cannot reopen the snapshot"; return false; }
```

### 1.1 Answers to the specific protocol questions

- **Complete write loop (retry on short write)?** No. One `write(2)` (717). A short write is *detected* (compared against `out.size()`) and fails the snapshot safely, but never retried. Linux `write(2)` transfers at most `0x7ffff000` bytes per call, so a snapshot larger than ~2 GiB (about 57 million content entries at 40 B each; `g_content_settled`/`g_content_settled_v2` are unbounded) can **never** be compacted and the journal grows forever (F9). No EINTR retry either.
- **File fsync?** Yes: `fsync(fd)` on the tmp file before the rename (718), return checked.
- **Directory fsync after rename?** Attempted (731-735) but **both the `open` and the `fsync` results are ignored, and the directory path is computed wrongly for any path without `/`** — which is the node's default (`tools/epoch_node.cpp:1411`: `if (explorer::g_registry_journal_path.empty()) explorer::g_registry_journal_path = "settled_registry.jnl";`). `find_last_of('/')` returns `npos`; `substr(0, npos)` returns the entire string, so `dir` is the journal *file*; the `dir.empty() ? "."` fallback can never fire. `open("settled_registry.jnl", O_RDONLY|O_DIRECTORY)` fails with ENOTDIR (verified, Appendix A H1 and the ENOTDIR check). The comment "the directory entry must be durable too" is therefore untrue in the default configuration (F1).
- **Atomic rename?** Yes — a single `rename(tmp, journal)` (726). Correct ordering: data fsync'd first, then one replace.
- **How is the previous generation preserved?** `unlink(prev)` then `link(journal, prev)` **before** the rename (724-725). Verified: `.prev` has the same inode as the old journal and byte-identical content (H2). The `link` result is ignored (F11). `.prev` is overwritten (unlinked) at every compaction, so only one generation is kept.
- **What happens on failure of each step?** See the table. Steps 7-11 and 14 fail safely (the live journal is untouched and remains open). Step 15 cannot "fail" visibly because its failures are ignored. Step 17 is the unsafe one (F2).

### 1.2 Boot recovery with every combination of (journal, .prev, .tmp)

Recovery code, `explorer.hpp:431-450`:

```cpp
    std::FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) {
        // P20 (DEF-444): a MISSING journal next to a sidecar is a crash inside a
        // compaction — recover, never start empty (an empty start would silently
        // forget every settlement). .tmp first (the newer state), then .prev.
        const std::string tmp = path + ".tmp", prev = path + ".prev";
        struct stat cst{};
        if (::stat(tmp.c_str(), &cst) == 0 && cst.st_size > 0 && ::rename(tmp.c_str(), path.c_str()) == 0)
            std::fprintf(stderr, "[registry] journal was missing: recovered the pending snapshot (.tmp)\n");
        else if (::stat(prev.c_str(), &cst) == 0 && ::rename(prev.c_str(), path.c_str()) == 0)
            std::fprintf(stderr, "[registry] journal was missing: recovered the previous generation (.prev)\n");
        f = std::fopen(path.c_str(), "rb");
    }
    if (!f) {   // no journal yet: start one (and KEEP the handle for appends)
        f = registry_journal_detail::open_append_private(path, nullptr);
```

Recovery runs **only when `fopen(path, "rb")` fails for any reason** (not only ENOENT, F17). The sidecars are never consulted when the live journal exists, and are never cleaned up.

| journal | `.tmp` | `.prev` | Recovery behaviour | Result (harness H3) |
|---|---|---|---|---|
| present | any (stale) | any | replay journal (451-575); sidecars ignored | correct; stale `.tmp` left on disk (c1) |
| present | absent | absent | replay journal | correct (c2) |
| missing | valid snapshot | present/absent | `rename(.tmp -> journal)` (438), replay | snapshot state (c3); `.prev` left in place |
| **missing** | **torn, >0 B** | **good** | `.tmp` renamed into place; replay sees an incomplete extended record -> torn tail -> `ftruncate(0)` | **boots OK with an EMPTY registry** (c4: `settled=0 records=0 torn=1 journal=0 B .prev=y`) — the good `.prev` is never read |
| **missing** | **hash-corrupt** | **good** | `.tmp` renamed into place; chain check fails | **boot REFUSED** ("chain broken at record 0") although `.prev` is good (c5) |
| missing | 0 B | good | `st_size > 0` false -> `rename(.prev -> journal)` (440) | `.prev` state (c6); `.prev` is *moved*, `.tmp` left |
| missing | absent | good | `rename(.prev -> journal)` | `.prev` state (c7) |
| missing | absent | absent | both branches fail -> `open_append_private` creates a new file | **empty registry, silent** (c8) |

In-band crash states during a snapshot (which of the above rows the next boot sees):

| Crash point | On-disk state | Next boot |
|---|---|---|
| after 715, during/after `write` (717) | journal=old, `.tmp` partial or 0 B | journal present -> replay old; **correct**, nothing lost |
| after `fsync(tmp)` (718), before 724-726 | journal=old, `.tmp` complete | replay old; correct (the complete `.tmp` is simply ignored and truncated at the next compaction) |
| after `unlink(prev)` (724) / `link` (725) | journal=old, `.tmp` complete, `.prev` absent / = old | replay old; correct |
| after `rename` (726), **rename not yet durable** (directory fsync skipped/failed) | (a) journal=new; or (b) journal=**old**, `.tmp`=new (snapshot + every record appended after the reopen, each fsync'd into the new inode) | (a) correct; (b) replays the OLD file and ignores `.tmp` -> **every post-compaction settlement is forgotten** (F1) |
| after reopen (737) | journal=new | correct |

Key observation on the recovery design: the comment says the sidecars handle "a crash inside a compaction", but an in-band crash can never leave the journal *missing* — `rename(2)` is atomic and the journal exists throughout. The "journal missing" branch is only reachable through out-of-band deletion (operator, script, a second process on the same data directory, or a lost *creation* directory entry, F12). For exactly those states the code trusts `.tmp` blindly (F3).

---

## 2. Return-value and EINTR audit (Q2)

| Call | Location | Return | If ignored / consequence | EINTR handled? |
|---|---|---|---|---|---|
| `open(path, O_WRONLY\|O_APPEND\|O_CREAT, 0600)` | explorer.hpp:400 | checked (`fd < 0`) | — | no (boot/reopen fails -> refuse to boot, or F2) |
| `fchmod(fd, 0600)` | :403 | **ignored** `(void)` | an inherited world-readable journal stays world-readable if fchmod fails; mode claims in DEF-443 unverified | no |
| `fdopen(fd, "ab")` | :404 | checked by callers (`!f`) | on failure the already-open `fd` is **leaked** (not closed) | no |
| `stat(path)` regular-file check | :426 | checked | — | n/a |
| `fopen(path, "rb")` | :431 | checked (`!f`) | any error is treated as "missing" (F17) | no |
| `stat(tmp)`, `rename(tmp,path)` | :438 | checked | but `.tmp` content is not validated (F3) | no |
| `stat(prev)`, `rename(prev,path)` | :440 | checked | — | no |
| `fread` loop | :452-453 | **only `> 0` is tested; `ferror()` is never consulted** | a mid-file read error looks like EOF -> torn tail -> **`ftruncate` destroys the unread tail** (F6) | no |
| `fclose(f)` (read handle) | :454 | ignored | benign | n/a |
| `fopen(path, "r+b")` | :578 | checked only by `if (t)`; failure is **silent and non-fatal** | truncation skipped; appends continue after the garbage -> later records lost on every replay (F5) | no |
| `ftruncate(fileno(t), off)` | :580 | **result discarded**; on *failure* the code executes `*why = ""` (clears the message) | same as above (F5) | no |
| `fclose(t)` | :582 | ignored | the truncation is **not fsync'd** before appends resume (F12) | n/a |
| `fwrite(rec)` | :607 | checked (`!= rec.size()`) | WriteFailed -> poisoned | n/a (stdio) |
| `fflush` | :608 | checked | FlushFailed -> poisoned | no |
| `fsync(fileno(journal))` | :609 | checked | SyncFailed -> poisoned; **a spurious EINTR would poison a healthy journal** and refuse all settlements until restart (F10, availability only) | **no** |
| `open(tmp, O_WRONLY\|O_CREAT\|O_TRUNC, 0600)` | :715 | checked | — | no |
| `write(fd, out, size)` | :717 | checked for short write | no retry/EINTR (F9) | **no** |
| `fsync(fd)` | :718 | checked | snapshot fails safely | **no** |
| `close(fd)` | :719 | **ignored** | benign after a successful fsync | n/a |
| `unlink(tmp)` | :720, :728 | ignored | stale `.tmp` left (harmless; truncated next time) | n/a |
| `unlink(prev)` | :724 | **ignored** | see F11 | n/a |
| `link(journal, prev)` | :725 | **ignored (explicit `(void)`)** | `.prev` silently missing (F11) | **no** |
| `rename(tmp, journal)` | :726 | checked | safe failure (old journal stays live) | **no** |
| `open(dir, O_RDONLY\|O_DIRECTORY)` | :733 | **ignored** (`if (dfd >= 0)`) | F1 | no |
| `fsync(dfd)` | :734 | **ignored** `(void)` | F1 | **no** |
| `close(dfd)` | :734 | ignored | benign | n/a |
| `fclose(old handle)` | :736 | ignored | benign (every append was flushed) | n/a |
| reopen `open_append_private` | :737 | checked | **unsafe consequence** (F2) | no |

Linux specifics: on local filesystems `fsync`, `rename`, `link`, `open` and `close` do not return EINTR in practice (NFS may for `fsync`/`rename`); `write` can. The code targets Linux (`O_DIRECTORY`, `/dev/full` in tests), so the EINTR exposure is low, but the write path has no loop at all.

---

## 3. Logical consistency of the snapshot (Q3)

### 3.1 Is it one consistent instant across all registries? Is it taken under the settlement locks?

**No — not by lock structure.** The snapshot copies `g_content_settled`/`g_content_settled_v2` under `g_work_mutex` (668-680) and `g_chain_commits`/`g_chain_epochs`/`g_next_work_id` under `g_chain_mutex` (681-690), **releasing both before acquiring `g_journal_mutex` at 691**. The header comment (665-666) states this explicitly: "the registry state is copied out first, then the journal is locked for the write."

The settlement (`tools/epoch_node.cpp`) holds `g_work_mutex` from line 1636 across the durable record (`journal_settle_record`, 2049-2051; takes `g_journal_mutex` inside `registry_journal_append`, explorer.hpp:596) and across the memory commit (2073-2081, chain mutex nested at 2077). Lock order in the settlement is work -> journal (chain taken and released separately at 2022-2040 and 2077).

Consequently a settlement whose entire critical section falls between line 680 (work released) and line 691 (journal acquired) is fsync'd into the **old** file — which the snapshot then demotes to `.prev` — while the copied `state` does not contain it. The in-memory registry and the live journal then disagree; the `prev_tip` written at 694 (read under the journal lock) *does* include that record's hash, so the snapshot even claims to compact through a record whose effect it does not contain. The same holds for the chain registry between 680 and 682 (a snapshot can contain a chain parent whose content entry is absent).

Harness H8 (two threads, one settling with the node's exact critical section, one snapshotting): **194 snapshots, 148,364 acknowledged (fsync'd, in-memory) settlements, 272 absent after replaying the live journal.** They exist only in `.prev`, which nothing reads unless the live file goes missing.

**Reachability in the node today: not reachable.** Both the compaction tick (epoch_node.cpp:1492) and the settlement (1636-2082) run in the single main `while (true)` loop (1460); `mark_content_remote` (891) is reached from `handle_decree`, whose callers (348/350 via `try_decrypt_envelope` at 2570/2631/2877, 1511, 2166, 3092) are all in that same loop; the only other threads are `hb_watchdog` (975) and the explorer HTTP server (1454-1457), and the latter only reads the registries under `g_work_mutex` (explorer.hpp:1503, 2093, 2256). The safety therefore rests on an unstated single-threaded-caller invariant, while the function itself uses three mutexes as if it were multi-threaded safe (F4). A correct structure exists within the declared lock order: take work -> chain -> journal together before copying (the settlement never holds chain while taking journal, so no inversion).

### 3.2 What is persisted and what is not

Persisted by the snapshot payload (`explorer.hpp:528`): `prev_tip(32) | n_content, (cid, wid)* | n_v2, (cid, wid)* | n_chain, (parent, 13 digests, epoch)* | next_work_id`.

| Registry | Persisted in snapshot | Restored on replay | Note |
|---|---|---|---|
| `g_content_settled` (content v1) | yes (670-674) | yes (534) | |
| `g_content_settled_v2` (content v2) | yes (675-679) | yes (541) | |
| `g_chain_commits` | yes (683-686) | yes (550) | bounded by `g_chain_cap` (65536 default) |
| `g_chain_epochs` | yes (687) | yes (551) | |
| remote marks (refusal) | yes, as the `CONTENT_REMOTE` sentinel inside `g_content_settled` | yes (554-555 recount) | the **attribution** `g_content_remote_attr` is **not** in the snapshot (F7) |
| `g_next_work_id` | yes (689) | yes (557-560, only if greater) | not advanced by incremental `JREC_SETTLE` replay (F8) |
| `g_content_remote_attr` (DEF-445 who/when/which decree) | **no** | from `JREC_REMOTE` only (511) | lost at the first compaction + restart |
| stake (`econ::StakeRegistry g_stake_reg`, deposited at epoch_node.cpp:2095) | no | no | no persistence found anywhere (`econ/stake.hpp` has no file I/O) — F16 |
| epoch counters (`g_chain_epoch`, `g_chain_admitted_epoch`) | no | no | per-epoch quota resets on restart |
| boot-lifetime counters (`g_content_conflicts`, `g_chain_refused_*`, `g_journal_*`) | no | no | by design |
| recent decrees / `digest_chain` | no (only a `claim_id` inside `JREC_REMOTE`) | no | out of journal scope |
| `g_demand_models`, `g_demand_datasets`, `g_model_registry` | no | no | `JREC_SETTLE` with `v2 != 0` restores `g_content_settled_v2` entries for models the node no longer knows |

### 3.3 "Which persisted registry is written to disk but never restored on replay?"

**The premise is not borne out.** Every field of the snapshot payload is consumed by the replay at 527-564. The three real, adjacent gaps are:

1. `g_content_remote_attr` — persisted by `JREC_REMOTE` and restored from it (511), but **omitted from the snapshot**, so it is lost at compaction (F7, reproduced H4: `attr=1` after incremental replay, `attr=0` after snapshot replay, while the refusal `marked=1` survives).
2. The 32-byte `prev_tip` at the head of the payload — written at 694, **never read** (`std::size_t q = 32;` at 529 skips it; nothing else references it).
3. `g_next_work_id` — restored from the snapshot only; incremental records carry `work_id` but replay (514-526) never advances the counter (F8, reproduced H5: 20 settle records with ids up to 1020, `g_next_work_id == 1` after replay; restored to 1021 only after a snapshot). The comment at 689 ("work ids never repeat across a restart") holds only after a compaction.

---

## 4. Chain hashing in the snapshot (Q4)

- **What it hashes from:** the **zero tip**. `explorer.hpp:700-707`:
  ```cpp
  registry_journal_detail::put32(cat, std::array<std::uint8_t, 32>{});
  cat.push_back(JREC_SNAPSHOT);
  cat.push_back(0xFF); cat.push_back(0xFF);
  for (int k = 0; k < 4; ++k) cat.push_back((std::uint8_t)((std::uint32_t)pl.size() >> (8 * k)));
  cat.insert(cat.end(), pl.begin(), pl.end());
  ```
  The tip being compacted (`g_journal_chain`, read under the journal lock at 694) rides inside the payload as `prev_tip`; the record hash itself chains from `0^32`.
- **How replay treats it:** `explorer.hpp:480-486` recomputes the extended-record hash **also from the zero tip**, independent of `g_journal_chain`, and at 495 sets `g_journal_chain = stored`. The `prev_tip` is never compared with anything (529). After replay, subsequent 16-bit records chain from the snapshot hash (488), and in-process the snapshot sets `g_journal_chain = h` (739) so post-snapshot appends chain correctly (verified H2: a post-snapshot record appends to the new inode and replays, harness and test S4).
- **Consequences (F13, DESIGN QUESTION):**
  - The chain is **not continuous across generations**: it restarts from zero at every compaction. The header comment at 346-347 ("its chain hash continues from the tip it snapshotted") is inaccurate; only an unauthenticated field "records" the link.
  - Nothing binds a snapshot to its predecessor. Any hash-valid snapshot is accepted as the first record; the previous generation is overwritten at the next compaction, so the link cannot be audited later either.
  - The replay does not enforce "first record": a snapshot record placed mid-file passes its (position-independent) check and re-seeds `g_journal_chain`, after which the remaining records must chain from it. Not reachable in band (snapshots are always written to a fresh file).
  - Within a file, continuity **is** verified record-by-record for 16-bit records (488), and the test's flipped-byte case (S7) confirms a broken chain refuses the boot.

---

## 5. The append path (Q5)

`registry_journal_append` — `explorer.hpp:595-624`; `journal_settle_record` — 627-640.

```cpp
    if (std::fwrite(rec.data(), 1, rec.size(), g_registry_journal) != rec.size()) { st = JournalStatus::WriteFailed; ... }
    else if (std::fflush(g_registry_journal) != 0) { st = JournalStatus::FlushFailed; ... }
    else if (::fsync(::fileno(g_registry_journal)) != 0) { st = JournalStatus::SyncFailed; ... }
    if (st != JournalStatus::Ok) { g_journal_poisoned = true; ... return st; }   // the on-disk tail may be torn: the next replay drops it
    g_journal_chain = next;          // advances ONLY after a confirmed sync
```

- **Fully written before fsync?** Yes. The record is built in one buffer (599-604), `fwrite`'d with the count checked, `fflush`'d (all bytes handed to the kernel) and only then `fsync`'d. The hash is computed over the pre-record tip (603) and installed only after a confirmed sync (620), so the in-memory tip never runs ahead of the durable tip. `fsync` (not `fdatasync`) is used; both are sufficient for appends.
- **Torn tail: detected and dropped, or corrupting?** Detected and dropped, never accepted. Replay (457-476) treats as torn: fewer than 3 header bytes; a zero type byte followed by only zero bytes (460-464); an incomplete extended header (470); an incomplete body (`off + hdr + len + 32 > total`, 476). The file is then truncated to the last complete record (577-584). A torn record cannot be *accepted* because its SHA-256 chain hash would have to match. Test S7 (garbage `0x5A` tail, len 0x5A5A -> incomplete body) and S8 (zero tail) cover two shapes.
- **Caveats:**
  - A tail whose header happens to describe a *complete-length* record (e.g. garbage with small `len`, or stale blocks exposed by delayed allocation) is not classified as torn; it fails the chain check and **refuses the boot** (F14, reproduced H7: `type 4, len 5` + 37 B garbage -> "journal chain broken at record 1"). Fail-closed, but a crash artifact becomes an operator-visible outage.
  - The truncation itself is best-effort and unfsync'd (F5, F12). Reproduced consequence (H6): file = `[rec1][40 B garbage][rec2 chained from rec1]` -> boot OK, `records=1 torn=1`, **rec2 (durably fsync'd) is lost**, file truncated to 108 B. If the boot-time `fopen("r+b")` or `ftruncate` fails, the node still opens the file `O_APPEND` and writes every later record *after* the garbage, where the next replay discards it.
  - `fsync` failing after the data nevertheless reached the disk leaves a complete, hash-valid record for a settlement the node **refused** (poisoned, `uw = 0`, epoch_node.cpp:2052-2069). On restart that content id is settled although nobody was credited for it: the work is burned, not double-credited (fail-closed direction; see Q6).
- **Hash chain continuity on replay?** Yes within a file: every 16-bit record is recomputed from the previous stored hash starting from the zero tip (488), and `g_journal_chain = stored` only after the comparison (490-495). The extended snapshot record is verified against the zero tip (above).

---

## 6. Fewer or more credits than durable (Q6)

"Credits" has two sides here: the **content registry** (what the journal makes durable — the *refusal* of a second credit) and the **stake** (`g_stake_reg.deposit`, epoch_node.cpp:2095 — the *credit* itself, which the journal does not persist at all, F16).

**Boot with FEWER credits/registry entries than it durably wrote — yes, via:**
1. F1: rename not durable after a compaction (directory fsync never performed in the default configuration) -> the old journal is replayed and every post-compaction fsync'd record, stranded in `.tmp`, is forgotten.
2. F3: a torn `.tmp` next to a good `.prev` -> boots with an empty registry.
3. F5: records appended after an untruncated torn tail are discarded on replay.
4. F6: a read error during replay truncates the file to the readable prefix.
5. F2: after a failed reopen, settlements are credited in memory with **no record at all**; they are gone at the next restart (during the run the node holds credits that were never durable).
6. F4 (library level only): settlements that exist only in `.prev`.
7. Every restart: the stake is not persisted, while the content registry is — the node can neither re-earn nor recall those credits (F16).

**Boot with MORE than durable — not found.** Replay only ever installs states that correspond to hash-valid records. The one edge is a record whose `fsync` failed but whose bytes reached disk (Section 5): the node boots with a settled content id for a settlement it refused. That does not invent a credit (the registry entry only refuses future credit; the stake deposit never happened and is not restored).

---

## 7. Open flags, mode, regular-file check (Q7)

- **O_APPEND?** Yes. `explorer.hpp:400`: `::open(path.c_str(), O_WRONLY | O_APPEND | O_CREAT, 0600)` and `fdopen(fd, "ab")` at 404; every open of the live journal goes through `open_append_private` (445, 585, 737). (Consequence when the torn-tail truncation has silently failed: appends land after the garbage — F5.)
- **Mode 0600?** Yes. `0600` at creation (400) and `fchmod(fd, 0600)` on every open (403, return ignored). The snapshot tmp file is created `0600` (715) but is umask-subject with no `fchmod`; with an owner-write-clearing umask the reopen's `O_WRONLY` open would fail and trigger F2. Tested by S6 for the append path only.
- **Regular-file check?** Yes, for the live path only: `explorer.hpp:423-430`
  ```cpp
        struct stat st{};
        if (::stat(path.c_str(), &st) == 0 && !S_ISREG(st.st_mode)) {
            if (why) *why = path + " is not a regular file — refusing (DEF-443)";
            return false;
        }
  ```
  It uses `stat` (follows symlinks; a symlink to a regular file is accepted, a symlink to `/dev/zero` is refused) and is not applied to `.tmp`/`.prev` before they are renamed into place; `.tmp` is opened with `O_CREAT|O_TRUNC` without `O_EXCL`/`O_NOFOLLOW` (715). These need directory write access, which is already outside the honest threat model stated at 283-285.

---

## 8. What `test_step84_journal_durability.cpp` tests vs. leaves untested

Tested:
- S1 (98-124): `JREC_CONTENT`/`JREC_CHAIN` P19 forms replay.
- S2 (126-144): one-record settlement round-trip (v1, v2, work id, chain, epoch).
- S3 (145-165): `/dev/full` write failure -> `WriteFailed`/`FlushFailed`, hash not advanced, poisoned, later appends `Poisoned`; a restart replays the healthy file.
- S4 (167-214): snapshot -> one record; a record appended after it; replay equals the pre-snapshot state for `g_content_settled`, `g_content_settled_v2`, `g_chain_commits` (**3 of 13 digests compared**), `g_content_remote_marked`; file smaller; `.prev` is a regular file and replays on its own.
- S5 (216-240): 200,000 hand-built records replay under 30 s.
- S6 (242-255): created `0600`; `/dev/zero` refused by name; `/tmp` refused.
- S7 (257-277): a `0x5A`-garbage tail inside a settle record dropped + truncated; a flipped byte in a complete record refuses the boot.
- S8 (279-300): a zero tail dropped; snapshot; **the `.prev` recovery branch only** (live file removed after a snapshot, so no `.tmp` exists).

Untested (each maps to a finding):
- the `.tmp` recovery branch (438) in any form — valid, torn, 0-byte, hash-corrupt — and the `.tmp`-over-`.prev` precedence (F3);
- the directory fsync, including the default slash-less path (F1); the first-creation directory entry (F12);
- `link()` failure / absent `.prev` (F11); two consecutive snapshots on one path (`unlink(prev)` + `link` on the second);
- a short `write` / EINTR / `fsync` failure in the snapshot; a snapshot over 2 GiB (F9, F10);
- the reopen failure after the snapshot and the caller's `if (g_registry_journal)` guard (F2);
- any concurrency between settlement and snapshot (F4); the test is single-threaded and the node's single-threaded masking is not asserted anywhere;
- the torn-tail truncation failing or not being durable (F5, F12); a complete-length garbage tail (F14); `fread` errors (F6);
- `g_content_remote_attr` after a snapshot (F7) — `reset_state()` (81-87) does not even clear it; `g_next_work_id` (F8);
- the `prev_tip` field (F13); the snapshot bounds checks (F15);
- `fchmod` on a pre-existing world-readable file; `O_APPEND` (only implicit);
- the node's actual boot path (epoch_node.cpp:1410-1421) and the "journal missing, nothing to recover -> empty start" case.

---

## 9. Findings (detail)

### F1 — Directory fsync skipped for the default journal path — CONFIRMED, high
`explorer.hpp:732`: `g_registry_journal_path.substr(0, g_registry_journal_path.find_last_of('/'))`. With no `/`, `find_last_of` returns `npos` and `substr(0, npos)` returns the whole path; `dir.empty()` is never true. `open(<journal file>, O_RDONLY|O_DIRECTORY)` -> `ENOTDIR` (verified on an existing regular file), `dfd < 0`, block skipped, no log. The default path is set at `tools/epoch_node.cpp:1411`; only `--registry-journal some/dir/x.jnl` gets the fsync. Consequence: after any compaction, until the filesystem commits the directory on its own (seconds on ext4 defaults), a crash can leave `journal -> old inode`, `.tmp -> new inode`. The next boot replays the old journal (correct as of the snapshot) and ignores `.tmp`, which holds the snapshot plus every settlement fsync'd after the reopen. Those settlements exist in memory only until the crash -> forgotten -> the same content can be credited again (the T2 restart double-credit the journal exists to close). Fix: use `find_last_of` with a `npos` check (`dir = "." `), check `open`/`fsync` results and fail the snapshot (or poison) if the directory cannot be synced; fsync the directory also after the recovery renames and after the first creation.

### F2 — Failed reopen after the snapshot turns the fail-closed journal fail-open — CONFIRMED (traced), high
`explorer.hpp:736-738` closes the old handle and assigns the reopen result directly; on failure `g_registry_journal == nullptr` and the function returns false. The caller prints "compaction REFUSED" and keeps running (`tools/epoch_node.cpp:1496-1497`); the next tick's condition `explorer::g_registry_journal && ...` (1489) is false, so compaction is never retried. The settlement path guards the durable record on the same pointer:
```cpp
                                    if (explorer::g_registry_journal) {
                                        const auto js = explorer::journal_settle_record(
```
(`tools/epoch_node.cpp:2048-2049`) and commits the credit at 2071-2081 whenever the guard is skipped. `journal_settle_record` would have returned `NotOpen` (630) and `registry_journal_append` returns `NotOpen` (597), but neither is called. The node has silently reverted to the volatile law with `--registry-law journal` in effect. Realistic triggers: `EMFILE`/`ENFILE` at the reopen (the main loop holds listener + peer sockets), `ENOMEM` in `fdopen` (which also leaks the fd, 404), a read-only remount after a filesystem error. Fix: treat a null handle under the journal law as `NotOpen` and refuse credit (remove the pointer guard, or have the snapshot poison the journal / abort the process on reopen failure).

### F3 — Recovery prefers an unvalidated `.tmp` over a good `.prev` — CONFIRMED (reproduced), medium
`explorer.hpp:438`: `if (::stat(tmp.c_str(), &cst) == 0 && cst.st_size > 0 && ::rename(tmp.c_str(), path.c_str()) == 0)` — the only validation is `st_size > 0`. The `.tmp` is renamed over the path before its content is read, so the `.prev` branch (440) can no longer be chosen. Reproduced (H3): torn `.tmp` (first 100 B of a valid snapshot) + good `.prev` -> `boot=OK settled=0 records=0 torn=1 journal=0 B .prev=y`; hash-corrupt `.tmp` + good `.prev` -> `boot=REFUSED ... 'journal chain broken at record 0'`. The first outcome is precisely the "empty start [that] would silently forget every settlement" the comment at 434-435 says the code must prevent. Precondition is an out-of-band missing journal (Section 1.2), which is the only situation this code exists for. Fix: open and fully validate (chain check) a candidate before renaming it into place; try `.tmp`, then `.prev`, then fail; never truncate a recovered candidate to zero without refusing.

### F4 — Snapshot copy-out not atomic with the journal lock — CONFIRMED at library level (reproduced), latent in the node, medium
See Section 3.1 and Appendix A H8. The window is `explorer.hpp:680-691`. Currently masked by single-threaded callers; the function is a public header API whose comment (662-663) only says it is "called from the main loop's tick". Fix: acquire `g_work_mutex` and `g_chain_mutex` and keep them while taking `g_journal_mutex` (order work -> chain -> journal; the settlement takes work -> journal and never holds chain while taking journal, so there is no inversion), copy the state, then release work and chain and keep only the journal lock for the I/O. Equivalently, re-copy the state once the journal lock is held.

### F5 — Boot-time torn-tail truncation is best-effort; appends resume behind the garbage — CONFIRMED consequence (reproduced), trigger traced, medium
`explorer.hpp:577-584`:
```cpp
    if (off != total) {   // torn tail: truncate to the last complete record
        std::FILE* t = std::fopen(path.c_str(), "r+b");
        if (t) {
            if (::ftruncate(fileno(t), (off_t)off) != 0 && why)
                *why = "";   // reported by the counters (the node boots: the tail was already rejected)
            std::fclose(t);
        }
    }
```
`fopen` failure is silent; `ftruncate` failure is discarded and *clears* the error string; the truncation is not fsync'd; the file is then opened `O_APPEND` (585) and every later record is written after the torn bytes, where the next replay stops and truncates. Reproduced (H6): `rec2` lost, file cut to 108 B. Fix: make truncation failure fatal (refuse to boot) or refuse to append until it succeeds; fsync after a successful truncation; fix the inverted `why` handling.

### F6 — `fread` errors treated as EOF, then truncation — PLAUSIBLE, medium-low
`explorer.hpp:452-453`: `while ((r = std::fread(tmp, 1, sizeof(tmp), f)) > 0) buf.insert(...)`; `ferror(f)` is never consulted. A mid-file read error (EIO) ends the loop early, so `buf` holds only the bytes read. The replay then parses that prefix. In the common case the cut lands inside a record, it is classified as a torn tail, and `ftruncate(path, off)` (580) permanently destroys the unread tail together with it: the node boots with fewer entries (silent loss on a possibly transient error, and the operator loses the chance to retry once the disk is repaired). If the cut happens to land on a record boundary, no truncation occurs, but `g_journal_chain` is left at the tip of the *read* prefix, so the next append is hashed from a tip that is not the file's last record and the following boot fails the chain check. Fix: check `ferror(f)` after the loop and refuse to boot on a read error.

### F7 — Remote-mark attribution omitted from the snapshot — CONFIRMED (reproduced), low
Section 3.3; H4. Fix: serialise `g_content_remote_attr` in the snapshot payload and restore it.

### F8 — `g_next_work_id` not advanced by incremental replay — CONFIRMED (reproduced), low
Section 3.3; H5. Fix: in the `JREC_SETTLE` replay (514-526), `g_next_work_id = max(g_next_work_id, wid + 1)` for `wid != CONTENT_REMOTE`.

### F9 — Single `write()`, no short-write loop, no EINTR retry in the snapshot — CONFIRMED (traced), low
`explorer.hpp:717`. Fail-safe (the snapshot is refused, the live journal is untouched) but a registry over ~2 GiB can never be compacted. Fix: loop until all bytes are written, retry on `EINTR`.

### F10 — No EINTR handling anywhere — CONFIRMED (traced), low
Section 2. Most consequential on `fsync` at 609 (poison -> all settlements refused until restart). Low on local Linux filesystems.

### F11 — `link()`/`unlink(prev)` results ignored — CONFIRMED (traced), low
`explorer.hpp:724-725`. `.prev` may be absent (filesystem without hard links) or stale (unlink failed, link got `EEXIST`). The test's `S_ISREG` check (207-208) would catch absence only on the test filesystem.

### F12 — Truncation and first creation are not made durable — PLAUSIBLE (traced), low
No fsync after `ftruncate` (580) before appends resume; no directory fsync after the journal is first created (445). Safe on ext4/XFS in practice, not guaranteed by POSIX.

### F13 — Chain continuity across compactions is unverified — DESIGN QUESTION, medium-low
Section 4. If cross-generation auditability is wanted, the snapshot's hash should chain from the real previous tip (and replay should verify it against `.prev` or an operator-supplied tip); otherwise the comment at 346-347 should be corrected to say the chain restarts.

### F14 — Complete-length garbage tail refuses the boot — DESIGN QUESTION, low
Section 5; H7. Decide whether a *trailing* record that fails the chain check should be dropped as torn (fail-safe) rather than refusing the boot (fail-closed).

### F15 — Unsigned underflow in the snapshot payload bounds checks — PLAUSIBLE (traced), low
`explorer.hpp:531` `nc > (len - q) / 40` with `len < 40`; `:539` `nv2 > (len - q) / 40` and `:547` `(len - q - 8)` after `q += 8` past `len`. Requires a hash-valid crafted file (out-of-band write access, already outside the stated threat model), but yields out-of-bounds reads instead of a clean refusal. Fix: compute remaining = `len - q` only when `q <= len`, else fail.

### F16 — The credit side of the ledger is not durable — DESIGN QUESTION, medium (out of journal scope)
`g_stake_reg.deposit` (`tools/epoch_node.cpp:2095-2096`) follows the durable record, but the stake registry has no persistence. After a restart the node refuses all previously settled content (correct) and holds none of the credit it earned.

### F17 — "Missing" inferred from any `fopen` failure — PLAUSIBLE (traced), low
`explorer.hpp:432`. A transient failure (e.g. `EMFILE`) with a stale `.tmp` present would rename the stale file over a live journal. Fix: check `errno == ENOENT`.

---

## 10. Concurrent working-tree edit observed at 00:13 (NOT re-audited)

`git diff` of the uncommitted working tree against `15ae936` touches the journal region only at `registry_journal_append`'s fsync (old line 609) and the snapshot I/O block (old lines 717-738); the boot-recovery (431-450), replay (451-590) and the snapshot's copy-out (664-716) are unchanged as of 00:13:04. Based on reading that diff (not a re-audit):

**Appears to address:** F9 (a complete `write` loop with `EINTR` retry), F10 (`EINTR` retries on both `fsync`s, `link`, `rename`; `close` results checked), F11 (`link` failure is now reported and aborts the snapshot), the unchecked `fsync(dfd)` half of F1 (a failed directory fsync now poisons the journal instead of being ignored), and F2 (a failed reopen now sets `g_journal_poisoned = true; g_journal_error = "cannot reopen the snapshot after compaction"`, so later settlements are refused rather than credited memory-only).

**Regression introduced — the default journal path now poisons the journal on every compaction.** The directory derivation is unchanged:
```cpp
        const std::string dir = g_registry_journal_path.substr(0, g_registry_journal_path.find_last_of('/'));
        const int dfd = ::open(dir.empty() ? "." : dir.c_str(), O_RDONLY | O_DIRECTORY);
        if (dfd < 0) {
            if (why) *why = std::string("cannot open the journal directory: ") + std::strerror(errno);
            g_journal_poisoned = true; g_journal_error = "snapshot directory fsync failed (open)";
            return false;
```
(working-tree `explorer.hpp:765-770`; the default path is still `settled_registry.jnl`, working-tree `epoch_node.cpp:1439`). For that path `dir == path` and `open` fails with `ENOTDIR`, so under the new handling every compaction poisons the journal. Reproduced against the working-tree headers (`/tmp/hsma_audit_harness/wt_check.cpp`, run in an empty directory):
```
settle record: OK
snapshot on default path: ok=0 why='cannot open the journal directory: Not a directory' poisoned=1 error='snapshot directory fsync failed (open)'
next settle record after compaction: POISONED
```
The snapshot file is installed (103 B) and `.prev` kept, but from the first compaction onward (100,000 records by default) the node refuses every settlement until restarted, and the next compaction repeats it. `test_step84` uses `/tmp/hsma_step84_journal.jnl`, which contains a slash, so the conformance suite cannot see this. The derivation needs a `npos` check (use `"."` when there is no `/`), and a slash-less-path case should be added to the test.

**Not addressed by that edit as of 00:13:** F3 (`.tmp` preferred over `.prev` without validation), F4 (copy-out not atomic with the journal lock), F5 (best-effort torn-tail truncation), F6 (`ferror` unchecked), F7 (attribution omitted from the snapshot), F8 (`g_next_work_id` on incremental replay), F12, F13, F14, F15, F16, F17, and the `unlink(prev)`/`fchmod`/`fdopen`-leak notes in Section 2.

---

## Appendix A — Harness output (`/tmp/hsma_audit_harness/harness.cpp`, built with `g++ -std=c++17 -O1 -pthread -I <repo>/include -I <repo>/generated`)

```
== audit harness: journal snapshot / recovery / replay ==

[H1] the directory-fsync derivation for the node's DEFAULT journal path
    path='settled_registry.jnl' -> dir='settled_registry.jnl' (len 20); open(dir, O_RDONLY|O_DIRECTORY) = -1, errno=No such file or directory
   !! UNEXPECTED: the default (slash-less) path yields ENOTDIR -> the directory fsync is SILENTLY SKIPPED (line 84)
    for comparison 'data/settled_registry.jnl' -> dir='data'

[H2] the normal snapshot protocol on '/tmp/hsma_audit_harness/run/A/journal.jnl'
    before: 540 B, 5 records, inode 274242
    after : journal 303 B (inode 274281), .prev 540 B (inode 274242), .tmp exists=0, journal mode=0600

[H3] boot recovery with (journal, .prev, .tmp) combinations
    journal + stale .tmp + .prev (crash pre-rename) -> boot=OK settled=5 records=5 torn=0 journal=y(540 B) .prev=y .tmp=y why=''
    journal only                                 -> boot=OK settled=5 records=5 torn=0 journal=y(540 B) .prev=n .tmp=n why=''
    journal missing, .tmp VALID + .prev          -> boot=OK settled=5 records=1 torn=0 journal=y(303 B) .prev=y .tmp=n why=''
    >> the critical combinations:
    journal missing, .tmp TORN(100 B) + .prev GOOD -> boot=OK settled=0 records=0 torn=1 journal=y(0 B) .prev=y .tmp=n why=''
    journal missing, .tmp CORRUPT(hash) + .prev GOOD -> boot=REFUSED settled=0 records=0 torn=0 journal=y(303 B) .prev=y .tmp=n why='journal chain broken at record 0 (mid-file corruption or rewriting — refusing to boot)'
    journal missing, .tmp 0 B + .prev GOOD       -> boot=OK settled=5 records=5 torn=0 journal=y(540 B) .prev=n .tmp=y why=''
    journal missing, .prev only                  -> boot=OK settled=5 records=5 torn=0 journal=y(540 B) .prev=n .tmp=n why=''
    journal missing, nothing else                -> boot=OK settled=0 records=0 torn=0 journal=y(0 B) .prev=n .tmp=n why=''

[H4] remote-mark ATTRIBUTION across a snapshot
    before snapshot: marked=1 attr=1
    replay of INCREMENTAL records : marked=1 attr=1 (member=3)
    replay of the SNAPSHOT record : marked=1 attr=0

[H5] g_next_work_id across a restart
    after replaying 20 INCREMENTAL settle records (max wid 1020): g_next_work_id=1 (was 1021 before the restart)
    after replaying the SNAPSHOT record: g_next_work_id=1021

[H6] a torn tail that was NOT truncated, with records appended after it
    file = [rec1][40 B garbage][rec2]; boot=OK records=1 torn=1 settled=1 cid_of(2) present=0 file now 108 B (was 256 B)

[H7] a garbage tail whose header forms a COMPLETE-LENGTH record
    tail = type 4, len 5, 37 B garbage: boot=REFUSED torn=0 why='journal chain broken at record 1 (mid-file corruption or rewriting — refusing to boot)'

[H8] LIBRARY-LEVEL interleave: a settling thread vs registry_journal_snapshot
     (the node calls both from ONE thread today; this exercises the lock structure itself)
    snapshots=194, settlements acknowledged (fsync'd, in memory)=148364; after replay of the live journal: 272 of them are ABSENT
    -> CONFIRMED: the snapshot's copy-out is not atomic with the journal lock; settlements landing in between exist only in .prev

== harness done: 1 expectations failed (lines marked !! are the DEFECT confirmations) ==
```

Notes on the output: lines marked `!!` are the harness's own defect assertions firing (H1's expected `ENOTDIR` came back `ENOENT` only because the harness cwd had no journal file; the separate check on an existing regular file returned `ENOTDIR`). `[registry] ... recovered ...` lines from the library were filtered from this listing. H8's fsync rate (~25k/s) indicates the sandbox filesystem does not perform costly syncs; the loss count depends on the lock structure, not on fsync latency.
