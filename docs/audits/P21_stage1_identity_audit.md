# Stage 1 — Content Identity Audit (HSMA)

- Repository: `/home/z/projects/draft-0110051d-88c3-4b31-9c20-8d643a565527/hsma-core`
- Tree audited: `HEAD = 15ae936` (P20 evidence commit; production commit `855bdd5`).
- Working tree at audit time: every file quoted in this report (`usefulwork.hpp`, `usefuldemand.hpp`, `explorer.hpp`, `verifier.hpp`, `msscvote.hpp`, `pouw/model_commit.hpp`, `threshold/dkg_vss.hpp`, `threshold/h2g1.hpp`, `tools/epoch_node.cpp`) is identical to `HEAD`. A concurrent writer who is not this audit changed the tree while the audit ran: `M CMakeLists.txt` and four untracked files (`tools/poseidon_vectors.cpp`, `tools/mutation_driver.cpp`, `examples/pouw_experiment/reference_verifier.py`, `examples/pouw_experiment/mutation_campaign.py`). None of them define an identity (none contains an `HSMA/POUW/` domain string) and none was read for this report beyond a grep for those strings.
- Method: static reading only. Nothing was built, run or executed; every statement below is derived from the quoted source. Where a conclusion is an inference rather than a direct code fact it is labelled **[inference]**.
- This audit modified no repository file. The only file written is this report.
- Paths below are relative to the repository root unless absolute.

---

## 0. Executive summary

1. HSMA has **fifteen** distinct byte-level identities/commitments on the claim path (section 1). They use **three different integer encodings for `n`** (le32 in content/model/dataset identities, le64 in the claim id, be16 on the decree wire) and **two hash primitives** (`digest::sha256` single SHA-256 for every content identity; `consensus::sha256d` only on the legacy mcommit path). Tagged: `cid`, the fold's fallback map, `model_cid` (v1 and v2), `batch_cid`, `dataset_cid`, `cid_v2`, and the mcommit digest. Untagged: `ic`, `weights_sha256` and the claim id; `result32` is not hashed at all.
2. The P0.3 answer: **the current code treats byte-identical matrices under different model registrations as the SAME computation**, enforced by the model-independent v1 identity at the 409 door (`include/hsma/explorer.hpp:1498-1515`) and at strict settlement (`include/hsma/usefuldemand.hpp:343`). The model-bound check (`cid_v2`) by itself does **not** catch it. Since P20 the v2 registry is shadowed: every v2 hit implies a v1 hit, so `DUPLICATE_CONTENT_V2` is unreachable on the node's settlement path **[inference from the write order at `tools/epoch_node.cpp:2073-2075`]**.
3. The identity is **byte-exact, not semantic**. The same arithmetic with transposed operands (`B^T x A^T = (A x B)^T`) has a different `ic` and is credited as new work **[inference, not executed]** (section 3.6).
4. The content decree has **no nonce, sequence number, epoch or timestamp**. Replay protection is a 256-entry FIFO of 64-bit FNV-1a fingerprints that is populated before validation and never reset; 256 junk messages evict every honest fingerprint, after which a replayed signed decree is folded again (section 4).
5. The decree signature has **no domain tag, no epoch and no member id** in its signed preimage. Separation from vote/uptime/order-lock signatures is only by message length. A decree signed by any boot-committee member is accepted at any epoch; the signing polynomial is derived from a public seed, so the signature does not authenticate the member **[inference from `include/hsma/threshold/dkg_vss.hpp:38-71`]**.
6. The signature is **optional**: an unsigned 139-byte bound decree from a peer with a verified vote identity is accepted and marks content as settled-remotely (section 4.6).

---

## 1. Identity inventory

| # | Name | Preimage (bytes, in order) | Len | Hash | Tag | Defined at |
|---|------|---------------------------|-----|------|-----|-----------|
| L1 | `ic` input commitment | `le(A) \|\| le(B)` | 2·n²·32 | SHA-256 | none | `include/hsma/explorer.hpp:1177-1181`, `:162-175` |
| L2 | `result32` | `result_bytes[0..32)` = canonical LE of `C[0]` (row-major, i.e. `C[0][0]`) | 32 | not hashed | none | `tools/epoch_node.cpp:1786-1791`, `:2162-2164` |
| L3 | `cid` (v1 content identity) | `"HSMA/POUW/WORK-CONTENT/v1"` (25) `\|\|` le32(n) `\|\|` ic | 61 | SHA-256 | yes | `include/hsma/usefulwork.hpp:93-106` |
| L4 | claim id / work identity | le64(work_id) `\|\|` le64(n) `\|\|` ic `\|\|` result32 | 80 | SHA-256 | none | `include/hsma/verifier.hpp:65-78`; `tools/epoch_node.cpp:2144-2152`; `include/hsma/usefulwork.hpp:217-224` |
| L5 | legacy claim decree | claim_id(32) `\|\|` le64(work_id) `\|\|` be16(n) `\|\|` 0xC1 | 43 | — (carries L4) | 0xC1 type byte | `tools/epoch_node.cpp:2153-2157`; `include/hsma/usefulwork.hpp:180-182` |
| L6 | bound content decree | L5 `\|\|` cid(32) `\|\|` ic(32) `\|\|` result32(32) | 139 | — | 0xC1 at offset 42 | `include/hsma/usefulwork.hpp:181-195` |
| L7 | fold element of a decree | claim_id if canonical (< p), else first canonical SHA-256(`"HSM_DECREE_MAP_v1\|"` (18) `\|\|` claim_id `\|\|` le64(nonce)) | 32 or 58 | SHA-256 | yes (fallback only) | `include/hsma/usefulwork.hpp:244-261` |
| L8 | signed decree wire | L6 `\|\|` sig(96) `\|\|` member(8 BE) | 243 | BLS partial over H2G1(L6) | none in message | `tools/epoch_node.cpp:2177-2186`, `:3072-3091` |
| L9 | `model_cid` v1 | `"HSMA/POUW/MODEL/v1"` (18) `\|\|` le32(n) `\|\|` a_raw | 22 + n²·32 | SHA-256 | yes | `include/hsma/usefuldemand.hpp:67-85` |
| L10 | `model_cid_v2` (affine) | `"HSMA/POUW/MODEL/v2"` (18) `\|\|` le32(n) `\|\|` a_raw `\|\|` gamma_raw `\|\|` beta_raw | 22 + n²·32 + 64·n | SHA-256 | yes | `include/hsma/usefuldemand.hpp:98-116` |
| L11 | `weights_sha256` | SHA-256(a_raw) — the value the binding check actually compares | 32 | SHA-256 | none | `include/hsma/explorer.hpp:1879-1880`; `include/hsma/usefuldemand.hpp:244-246` |
| L12 | `batch_cid` | `"HSMA/POUW/BATCH/v1"` (18) `\|\|` b_bytes | 18 + n²·32 | SHA-256 | yes | `include/hsma/usefuldemand.hpp:120-130` |
| L13 | `dataset_cid` | `"HSMA/POUW/DATASET/v1"` (20) `\|\|` le32(n) `\|\|` le64(count) `\|\|` batch_cid[0..count) | 32 + 32·count | SHA-256 | yes | `include/hsma/usefuldemand.hpp:146-162` |
| L14 | `cid_v2` (model-bound content identity) | `"HSMA/POUW/WORK-CONTENT/v2"` (25) `\|\|` le32(n) `\|\|` ic `\|\|` model_cid | 93 | SHA-256 | yes | `include/hsma/usefuldemand.hpp:171-188` |
| L15 | mcommit `weight_digest` / commitment `C` (legacy dev path) | per 32-byte block: LE64(sha256d(`"HSM_MDL_v1"` (10) `\|\|` le64(blk) `\|\|` block)) summed mod 2^61−1; `C = digest + r·G mod (2^61−1)` | — | sha256d | yes | `include/hsma/pouw/model_commit.hpp:25-60` |

Tag lengths were measured with `printf '<tag>' | wc -c`. Four source comments state the wrong length (finding F9).

Adjacent identities not detailed here: the chain commitments `SHA256("HSMA/POUW/CHAIN-<OP>/v1" || le32(n) || op_bytes)` (`include/hsma/usefulchain.hpp:703-719`), keyed by L3.

---

## 2. Per-identity definitions

### 2.1 `cid` — the v1 content identity (L3)

`include/hsma/usefulwork.hpp:92-106`:

```cpp
using ContentId = std::array<std::uint8_t, 32>;
inline ContentId content_identity(unsigned n, const std::array<std::uint8_t, 32>& ic) noexcept {
    static const char DOMAIN[] = "HSMA/POUW/WORK-CONTENT/v1";   // 25 bytes + NUL
    std::uint8_t buf[sizeof(DOMAIN) - 1 + 4 + 32];
    std::memcpy(buf, DOMAIN, sizeof(DOMAIN) - 1);
    const std::size_t off = sizeof(DOMAIN) - 1;
    buf[off + 0] = (std::uint8_t)(n);           // le32(n): the house byte order
    buf[off + 1] = (std::uint8_t)(n >> 8);      // (put64 in the fold site is LE too)
    buf[off + 2] = (std::uint8_t)(n >> 16);
    buf[off + 3] = (std::uint8_t)(n >> 24);
    std::memcpy(buf + off + 4, ic.data(), 32);
    ContentId cid{};
    digest::sha256(buf, sizeof(buf), cid.data());
    return cid;
}
```

- Preimage: 61 bytes. Excludes work_id, submitter, node, epoch, model, dataset (by design, header comment lines 32-45).
- Consumers:
  - `include/hsma/usefulwork.hpp:127-134` composed `settle_claim` (dedup + registry write).
  - `include/hsma/usefulwork.hpp:225` `claim_decree_content` (re-derives the cid carried in a bound decree).
  - `include/hsma/explorer.hpp:1498` the 409 duplicate gate; `:1536-1540` the 409 body.
  - `include/hsma/verifier.hpp:204` `verify_pool` in-pool duplicate report.
  - `tools/epoch_node.cpp:1884` (`pcid0`), `:1914` (passed to strict settlement), `:2074` (registry commit), `:2121-2127` (open-policy reason log), `:2164` (decree extension).
  - Conformance: `test_step74_duplicate_work.cpp:136-155,189-229,283`; `test_step75_demand_policy.cpp:199`; `test_step76_chain_shape.cpp:205,329`; `test_step77_registry_bounds.cpp:155,219`; `test_step78_softmax_law.cpp:287`; `test_step80_layernorm_law.cpp:317`; `test_step81_layernorm_sample_law.cpp:325-326`; `test_step82_transformer_ops.cpp:233-273`; `test_step83_registry_journal.cpp:100-101,189`; `test_step84_journal_durability.cpp:305,320`.
  - Python mirrors (outside include/tools/conformance): `examples/pouw_experiment/p12_demand_experiment.py`, `trivial_mutation_probe.py:66`, `operator_a_submit.py:104`, `operator_b_verify.py:155`, `complete_model_v2.py:76`, `hsma_inference_settlement_experiment.py:414`.

### 2.2 `ic` — the input commitment (L1)

`include/hsma/explorer.hpp:1177-1181` (ingestion):

```cpp
{   // 6.11b: the commitment (heap, DEF-315) — fills the route-scope ic
    std::vector<std::uint8_t> cat(rawA.size() + rawB.size());
    std::memcpy(cat.data(), rawA.data(), rawA.size());
    std::memcpy(cat.data() + rawA.size(), rawB.data(), rawB.size());
    digest::sha256(cat.data(), cat.size(), ic.data());
}
```

`include/hsma/explorer.hpp:168-174` (faucet path, `bind_faucet_inputs`) builds the same concatenation from canonical re-serialization and hashes it identically. The worker re-derives it before proving (`tools/epoch_node.cpp:1669-1677`, `w.commitment_checked`), and `gvok = gvok && w.commitment_checked` (`:1768`).

- Preimage: raw submitted `a` hex bytes then raw `b` hex bytes, 2·n²·32 bytes. No tag, no length prefix, no `n`.
- The hash is over the RAW bytes, computed before the canonical parse (`:1183-1199`, `fe_from_le_bytes` rejects non-canonical encodings and a failed parse returns 400 at `:1211-1217`), so an accepted `ic` always equals SHA-256 over canonical bytes. The A/B boundary is not encoded; it is unambiguous only because `n` is carried separately in every identity that consumes `ic`.
- Consumers: L3, L4, L6, L14; stored on the work record (`explorer.hpp:113`); the in-flight duplicate scan compares `(n, ic)` directly (`explorer.hpp:196-200`); served to clients as `"commitment"` with `"commitment_law":"sha256(le(A)||le(B))"` (`explorer.hpp:1732-1736`).

### 2.3 `result32` — the result commitment (L2)

`tools/epoch_node.cpp:1786-1791`:

```cpp
w.result_bytes.reserve(gC.size() * 32);
for (const auto& fe : gC) {
    std::uint8_t ob[32];
    fp::fe_to_le_bytes(fe, reinterpret_cast<std::byte*>(ob));
    w.result_bytes.insert(w.result_bytes.end(), ob, ob + 32);
}
```

and `:2162-2164`:

```cpp
std::uint8_t r32[32] = {};
if (!w.result_bytes.empty()) std::memcpy(r32, w.result_bytes.data(), 32);
pl = usefulwork::claim_decree_extend(pl, pcid0, w.ic, r32);
```

- This is **not a digest of the result**. It is the first 32 bytes of the canonical-LE row-major serialization of `C`, i.e. the single field element `C[0][0] = sum_k A[0][k]·B[k][0]`. The other n²−1 result elements are bound only indirectly (through `ic`, since C is a deterministic function of the inputs).
- Asymmetry: the fold site omits the prefix when `result_bytes` is empty (`tools/epoch_node.cpp:2149-2150`, producing a 48-byte claim-id preimage), whereas the decree site zero-fills it. Both sites are only reached with a verified, non-empty result, so the two do not diverge on a live path.
- Consumers: L4 (all three implementations), L6.

### 2.4 Claim id and work id (L4)

Work id allocation, `include/hsma/explorer.hpp:179` and `:1673`:

```cpp
inline std::atomic<std::uint64_t> g_next_work_id{1};
...
wid = g_next_work_id.fetch_add(1);   // admitted: the id is consumed HERE
```

A node-local sequential counter, allocated inside the queue lock after every admission check. It is persisted only through the journal snapshot (`explorer.hpp:689`). Work ids are not namespaced by member or node.

Claim id, `include/hsma/verifier.hpp:65-78` (the reference definition):

```cpp
inline bool rederive_identity(const explorer::WorkItem& w, std::uint8_t out[32]) noexcept {
    if (!w.has_inputs || w.result_bytes.size() < 32) return false;
    std::vector<std::uint8_t> mat;
    mat.reserve(8 + 8 + 32 + 32);
    auto put64 = [&](std::uint64_t v) {
        for (int b = 0; b < 8; ++b) mat.push_back((std::uint8_t)(v >> (8 * b)));
    };
    put64(w.id);
    put64(w.n);
    for (std::uint8_t b : w.ic) mat.push_back(b);
    mat.insert(mat.end(), w.result_bytes.begin(), w.result_bytes.begin() + 32);
    digest::sha256(mat.data(), mat.size(), out);
    return true;
}
```

- Preimage: 80 bytes, no domain tag. `n` is le64 here (le32 in L3, be16 in L5).
- The law is implemented **three times** with no shared function: `verifier.hpp:65-78`, `tools/epoch_node.cpp:2144-2152`, `usefulwork.hpp:217-224`. They agree today; nothing ties them together.
- Consumers: `verifier.hpp:100-131` `verify_claim` (tier-1 identity), `:180-225` `verify_pool`; `tools/epoch_node.cpp:2153` (decree prefix), `:3072-3091` via the decree; `explorer.hpp:644-659` `mark_content_remote` stores the 32-byte claim id in the remote-mark attribution and the `JREC_REMOTE` journal record (`explorer.hpp:652-655`); `explorer.hpp:2153` serves it as `claim_identity`.

### 2.5 Model identity and registration (L9–L11, L15)

Registration is the HTTP route `POST /register_model` in `include/hsma/explorer.hpp:1786-1938`, running on the explorer thread. It has two disjoint registries.

(a) Content-addressed registry (the one strict settlement uses), `explorer.hpp:1874-1885`:

```cpp
const auto mcid = g_has
    ? usefuldemand::model_identity_v2(wn, wraw.data(), wraw.size(),
                                      hexbytes(post_body, gpos).data(), (std::size_t)wn * 32,
                                      hexbytes(post_body, bpos).data(), (std::size_t)wn * 32)
    : usefuldemand::model_identity(wn, wraw.data(), wraw.size());
std::array<std::uint8_t, 32> whash{};
digest::sha256(wraw.data(), wraw.size(), whash.data());
bool fresh = false;
{   std::lock_guard<std::mutex> lk(g_demand_mutex);
    fresh = g_demand_models.find(mcid) == g_demand_models.end();
    if (fresh) g_demand_models[mcid] = usefuldemand::RegisteredModel{wn, whash, gamma, beta};
}
```

- `model_identity` (`usefuldemand.hpp:67-85`): SHA-256 over `"HSMA/POUW/MODEL/v1"` (18 bytes) || le32(n) || the RAW weight bytes as submitted.
- `model_identity_v2` (`usefuldemand.hpp:98-116`): SHA-256 over `"HSMA/POUW/MODEL/v2"` (18 bytes) || le32(n) || a_raw || gamma_raw || beta_raw.
- Registration is idempotent on content for v1: the same (n, bytes) yields the same cid and `fresh:false` (`explorer.hpp:1794-1795`). It is Sybil-open (no identity, bond or authentication; `explorer.hpp:1795-1798`, `:1894`).
- The binding check compares `SHA256(canonical a bytes)` with the stored `weights_sha256` (`usefuldemand.hpp:238-247`), not the model cid itself:

```cpp
inline bool model_binding_ok(const std::map<usefulwork::ContentId, RegisteredModel>& reg,
                             const usefulwork::ContentId& model_cid,
                             unsigned n, const std::uint8_t* a, std::size_t a_len) noexcept {
    const auto it = reg.find(model_cid);
    if (it == reg.end()) return false;
    if (it->second.n != n) return false;
    std::array<std::uint8_t, 32> ahash{};
    digest::sha256(a, a_len, ahash.data());
    return ahash == it->second.weights_sha256;
}
```

- Gamma/beta are domain-checked at registration (`explorer.hpp:1861-1868`, `usefuldemand.hpp:205-229`) and stored, but no binding check ever reads them; they enter only L10 and the affine chain commitment.
- The registry `g_demand_models` (`explorer.hpp:220`) is process memory. It is not written to the journal and not in the snapshot (`explorer.hpp:664-690` persists only `g_content_settled`, `g_content_settled_v2`, `g_chain_commits`, `g_next_work_id`). After a restart, settled content stays refused but no model can bind until re-registered.
- Consumers of `model_identity`/`model_identity_v2`: `explorer.hpp:1875,1878`; conformance `test_step75_demand_policy.cpp:156-162`, `test_step81_layernorm_sample_law.cpp:262,265`. Consumers of the model cid: L14; `tools/epoch_node.cpp:1899,2099-2100`; `explorer.hpp:1682`.

(b) Legacy u64 registry (Phase 6.20 dev path), `explorer.hpp:1904-1934`, storing into `g_model_registry` / `g_model_openings` (`:211-212`). It fabricates deterministic weights from the id (`:1913`), derives `weight_digest` and `commit` (`include/hsma/pouw/model_commit.hpp:25-60`). At submission (`explorer.hpp:1226-1255`) the digest is computed over `rawA || rawB` (`:1205-1209`), i.e. the whole input, not a model. The admitted `bind_model` is stored as `w.model_id` (`:117`, `:1678`) and is **not read by any settlement, identity, decree or journal code**. It is a parallel identity with no effect on credit.

### 2.6 Demand identity and the strict policy (L12–L14)

- `batch_cid` (`usefuldemand.hpp:120-130`): SHA-256(`"HSMA/POUW/BATCH/v1"` || b_bytes).
- `dataset_cid` (`usefuldemand.hpp:146-162`): SHA-256(`"HSMA/POUW/DATASET/v1"` || le32(n) || le64(count) || concat(batch_cid)). Registration law: count >= 1 and all batch cids distinct (`usefuldemand.hpp:138-144`, enforced at `explorer.hpp:2010-2011`).
- `cid_v2` (`usefuldemand.hpp:171-188`):

```cpp
static const char DOMAIN[] = "HSMA/POUW/WORK-CONTENT/v2";   // 25 bytes + NUL
std::uint8_t buf[sizeof(DOMAIN) - 1 + 4 + 32 + 32];
std::memcpy(buf, DOMAIN, sizeof(DOMAIN) - 1);
const std::size_t off = sizeof(DOMAIN) - 1;
buf[off + 0] = (std::uint8_t)(n);
buf[off + 1] = (std::uint8_t)(n >> 8);
buf[off + 2] = (std::uint8_t)(n >> 16);
buf[off + 3] = (std::uint8_t)(n >> 24);
std::memcpy(buf + off + 4, ic.data(), 32);
std::memcpy(buf + off + 36, model_cid.data(), 32);
usefulwork::ContentId out{};
digest::sha256(buf, sizeof(buf), out.data());
```

  Preimage 93 bytes. `dataset_cid` and `batch_index` are deliberately excluded (`usefuldemand.hpp:166-170`).

- **Eligibility is not a digest.** A computation is bound to eligibility by the declared triple (`model_cid`, `dataset_cid`, `batch_index`) on the work record (`explorer.hpp:124-127`), checked twice by hash equality:
  - at admission: `explorer.hpp:1313-1317` (`model_binding_ok`) and `:1329-1333` (`provenance_ok`); failure is a 400 with no work id consumed (`:1338-1347`);
  - at settlement, re-derived from the verifier-held canonical bytes: `tools/epoch_node.cpp:1894-1903`.
- Eligibility rule reported at the door, `explorer.hpp:1745-1746`: `eligible = (g_demand_policy != "strict" || demand_class == PROVENANCED)`. The policy is the boot flag `--demand-policy strict|open`, default `open` (`explorer.hpp:223`).
- Strict settlement credit condition (`usefuldemand.hpp:338-345`): proof verified, 64 < n <= 256, `model_bound`, `provenanced`, chain edges re-derive, then the dedup laws.
- Consumers of `cid_v2`: `tools/epoch_node.cpp:1905-1914` (settlement), `:2075` (registry write); `explorer.hpp:1507-1525` (409 gate, second branch), `:1749-1752` (receipt), `:675-679` (journal snapshot); `usefuldemand.hpp:328,344,357`; conformance `test_step75_demand_policy.cpp:195-326`, `test_step84_journal_durability.cpp:306-332`.

### 2.7 The bound content decree (L5–L8)

`include/hsma/usefulwork.hpp:180-195`:

```cpp
inline constexpr std::size_t CLAIM_DECREE_LEGACY_LEN = 43;
inline constexpr std::size_t CLAIM_DECREE_CONTENT_LEN = 43 + 32 + 32 + 32;   // 139 (P20: bound form)
inline constexpr std::uint8_t CLAIM_DECREE_TYPE = 0xC1;
inline std::vector<std::uint8_t> claim_decree_extend(const std::vector<std::uint8_t>& legacy,
                                                     const ContentId& cid, const std::array<std::uint8_t, 32>& ic,
                                                     const std::uint8_t* result_first32) {
    // (comment lines 186-189 omitted here)
    std::vector<std::uint8_t> out(legacy);
    out.insert(out.end(), cid.begin(), cid.end());
    out.insert(out.end(), ic.begin(), ic.end());
    out.insert(out.end(), result_first32, result_first32 + 32);
    return out;
}
```

Layout (byte offsets): claim_id `[0,32)` | work_id le64 `[32,40)` | n be16 `[40,42)` | 0xC1 `[42]` | cid `[43,75)` | ic `[75,107)` | result32 `[107,139)`.

Receiver-side binding check, `include/hsma/usefulwork.hpp:217-226`:

```cpp
std::vector<std::uint8_t> mat;
for (int k = 0; k < 8; ++k) mat.push_back((std::uint8_t)(wid >> (8 * k)));
for (int k = 0; k < 8; ++k) mat.push_back((std::uint8_t)((std::uint64_t)n >> (8 * k)));
mat.insert(mat.end(), ic.begin(), ic.end());
mat.insert(mat.end(), r32, r32 + 32);
std::array<std::uint8_t, 32> want{};
digest::sha256(mat.data(), mat.size(), want.data());
for (int k = 0; k < 32; ++k) if (want[(std::size_t)k] != payload[(std::size_t)k]) return false;
const ContentId want_cid = content_identity(n, ic);
return want_cid == cid_out;
```

This confirms the task's stated law: `digest = SHA256(wid(8) || n(8) || ic || r32)` (80 bytes) and `cid = content_identity(n, ic)`. The check is internal consistency only; it proves nothing about who settled the work or whether it was settled. It performs no band check on `n`.

- The fold absorbs only the first 32 bytes (the claim id): `tools/epoch_node.cpp:835` `fe_from_payload(payload)` -> `decree_digest_to_field(p.data())`. The extension bytes are covered by the signature (L8) and are derivable from the claim id's preimage fields.
- Consumers of the decree helpers: `tools/epoch_node.cpp:811` (receiver binding), `:2164` (sender); conformance `test_step83_registry_journal.cpp:184-202`.

---

## 3. P0.3 — "Should the same matrices under a different model registration count as the same computation?"

### 3.1 What the current code does

**Current answer: the SAME computation, settling once, regardless of model registration.** Two independent layers enforce it with the v1 identity.

Layer 1 — the 409 door, `include/hsma/explorer.hpp:1497-1515` (unchanged by P20; present in the P19 tree):

```cpp
if (has_in) {
    const auto gate_cid = usefulwork::content_identity(n, ic);
    const char* dup = nullptr;
    std::uint64_t dup_wid = 0;
    usefulwork::ContentId gate_cid_v2{};
    {
        std::lock_guard<std::mutex> lk(g_work_mutex);
        // (comment lines 1504-1506 omitted here)
        if (demand_bound)
            gate_cid_v2 = usefuldemand::content_identity_v2(n, ic, demand_model);
        auto sit = g_content_settled.find(gate_cid);
        if (sit != g_content_settled.end()) {
            // P19 (DEF-441): a settled-elsewhere mark names itself
            dup = (sit->second == CONTENT_REMOTE)
                ? "duplicate_work: content already settled on a peer (decree-law content)" :
                  "duplicate_work: content already settled";
```

The v1 lookup runs for every ingested claim, bound or not, before the v2 lookup (`else if (demand_bound)` at `:1516`). A settled-remotely marked content is refused the same way.

Layer 2 — the P20 model-independent check in strict settlement, `include/hsma/usefuldemand.hpp:326-345`:

```cpp
inline SettleOutcome settle_demand_claim(
        std::map<std::uint64_t, std::uint64_t>& settled,             // work_id -> MACs (per-epoch, the existing map)
        std::map<usefulwork::ContentId, std::uint64_t>& content_v2,  // cid_v2 -> first work_id (process-persistent, DEF-426 discipline)
        std::uint64_t work_id,
        const usefulwork::ContentId& cid_v2,   // caller derived: content_identity_v2(n, ic, model_cid)
        bool model_bound, bool provenanced,
        bool proof_verified, unsigned n,
        std::size_t a_n, std::size_t b_n, std::size_t c_n,
        const SettleExtras& ex = SettleExtras{},
        bool register_state = true,
        std::map<usefulwork::ContentId, std::uint64_t>* content_v1 = nullptr,
        const usefulwork::ContentId* v1 = nullptr) noexcept {
    if (!proof_verified) return {0, SettleReason::FAILED_PROOF};
    if (n <= 64 || n > usefulwork::CLAIM_N_MAX) return {0, SettleReason::OUT_OF_BAND};
    if (!model_bound) return {0, SettleReason::USEFULNESS_UNBOUND};
    if (!provenanced) return {0, SettleReason::USEFULNESS_UNPROVENANCED};
    if (ex.chain_declared && !ex.chain_ok) return {0, SettleReason::CHAIN_BROKEN};
    if (content_v1 && v1 && content_v1->count(*v1)) return {0, SettleReason::DUPLICATE_CONTENT};
    if (content_v2.count(cid_v2)) return {0, SettleReason::DUPLICATE_CONTENT_V2};
    if (settled.count(work_id)) return {0, SettleReason::REPLAYED_WORK_ID};
```

and the registry write at `:355-359`:

```cpp
if (register_state) {
    settled[work_id] = w;
    content_v2[cid_v2] = work_id;      // first verified claim wins (DEF-426 discipline)
    if (content_v1 && v1) (*content_v1)[*v1] = work_id;
}
```

The only production call site, `tools/epoch_node.cpp:1884-1914`:

```cpp
const usefulwork::ContentId pcid0 = usefulwork::content_identity(gn, w.ic);   // the model-INDEPENDENT identity (DEF-444)
...
auto out = usefuldemand::settle_demand_claim(
    g_useful_settled, explorer::g_content_settled_v2,
    w.id, cid2, bound, prov, gvok, gn,
    gA.size(), gB.size(), gC.size(), ex,
    /*register_state=*/false, &explorer::g_content_settled, &pcid0);
```

The open-policy path never had a model dimension: it calls the composed `settle_claim` (`tools/epoch_node.cpp:1968-1971`), which dedups on v1 only (`usefulwork.hpp:127-129`).

### 3.2 When the v1 check fires

It returns `DUPLICATE_CONTENT` (0 MACs, `g_demand_zero_dupv1` incremented at `tools/epoch_node.cpp:1925-1926`) exactly when all of these hold:

1. `proof_verified`, `64 < n <= 256`, `model_bound`, `provenanced`, and any declared chain edge re-derives (the five earlier returns must not fire);
2. both `content_v1` and `v1` are non-null (the two trailing parameters default to `nullptr`);
3. `content_v1` contains an entry for `v1`. Entries are written on every credited settlement of either policy (`tools/epoch_node.cpp:2074`), by a settled-remotely mark (`explorer.hpp:648`), and by journal replay (`explorer.hpp:498,505,519,534`).

Because the v1 entry is written together with the v2 entry (`:2074-2075`), a v2 hit without a v1 hit cannot occur on one node. `DUPLICATE_CONTENT_V2` and the v2 branch of the 409 gate are therefore shadowed on the node path; they remain reachable only for callers that omit the v1 arguments (all of `conformance/test_step75_demand_policy.cpp` and `test_step76_chain_shape.cpp`).

### 3.3 When it does NOT fire

- **Caller omits the v1 arguments.** The settlement function takes `cid_v2` and `v1` as opaque caller-supplied values and never sees `ic` or `n`-bound content; it cannot verify that `v1` corresponds to `cid_v2`. A wrong or zero `v1` silently disables the check. CA-R418 ("every registry that decides credit or refusal uses ONE content identity") is enforced by the caller, not by the law's definition.
- **Earlier reason masks it.** A duplicate that is unbound or unprovenanced is reported as `USEFULNESS_UNBOUND` / `USEFULNESS_UNPROVENANCED`, not as a duplicate.
- **Restart without `--registry-law journal`.** `g_content_settled` is process memory; the default is `volatile` (`explorer.hpp:295`).
- **Cross-node before the decree arrives** (the T3 race acknowledged in `explorer.hpp:291-294` and DEF-445).
- **Bytes differ although the arithmetic is the same** (section 3.6).
- **Gate/enqueue gap.** The 409 gate (`explorer.hpp:1502-1533`) and the enqueue (`:1647-1704`) are two separate acquisitions of `g_work_mutex`; two concurrent identical submissions can both pass the door. Settlement still credits only one **[inference]**.

### 3.4 Does the model-bound check catch the same GEMM under two registrations?

**No, not by itself.** `cid_v2 = SHA256("HSMA/POUW/WORK-CONTENT/v2" || le32(n) || ic || model_cid)` changes whenever `model_cid` changes.

- Under the v1 model identity it cannot happen: re-registering the same weights returns the same cid (`explorer.hpp:1794-1795,1883`), so `cid_v2` is unchanged and the v2 check does catch re-provenancing across datasets.
- Under the v2 affine identity it happens trivially: identical weights with any different in-domain `(gamma, beta)` pair give a distinct `model_cid` (gamma_i in [-2^18, 2^18], beta_i in (-2^26, 2^26), n elements each; `usefuldemand.hpp:205-209`). Gamma and beta do not enter the GEMM. Before P20 each such registration produced a fresh `cid_v2` and a fresh credit; this is the "6 registrations, 1 GEMM, 6 credits" finding recorded in DEF-444.
- P20 closes it with the v1 check. `conformance/test_step84_journal_durability.cpp:301-316` pins it: two model cids over the same `(n, ic)` produce two v2 ids (`:308`), the second settlement returns `DUPLICATE_CONTENT` (`:314`).

### 3.5 Design observation for the write-down

`cid_v2` contradicts CA-R418 as written: its input `model_cid` (v2 form) contains gamma/beta, which do not change the GEMM, yet `g_content_settled_v2` still decides refusal (`DUPLICATE_CONTENT_V2`, `explorer.hpp:1521-1525`). After P20 it adds no refusing power on the node path. The write-down should either drop `cid_v2` from credit/refusal decisions or bind a model identity stripped of affine parameters.

Also note: when a claim is not bound, the node computes `cid_v2` with a zero model cid (`tools/epoch_node.cpp:1888,1899,1905`). That "null-model" identity is well defined but never written, because unbound claims never settle under strict.

### 3.6 Boundary: byte identity is not computation identity

The identity is exact over `(n, le(A), le(B))`. Two arrangements of the same scalar products are not caught:

- **Transposed operands.** `B^T x A^T = (A x B)^T` performs the same n^3 products with the indices permuted, but the operand bytes differ, so `ic`, `cid` and `cid_v2` all differ. With Sybil-open registration the transposed weights can be registered as a new model and the transposed batch as a new dataset, and the claim settles for full credit again. No current check compares a result to the transpose of a known result **[inference from the definitions; not executed]**.
- **Operand swap** (`model_side: "b"`, `explorer.hpp:1286-1304`) yields `A x B` versus `B x A`, a different product; `ic` is unchanged only when the field bytes are unchanged, so a pure re-declaration of which side is the model is caught.

---

## 4. Content decree binding and replay protection (`tools/epoch_node.cpp`)

### 4.1 Sender

`tools/epoch_node.cpp:2153-2166` (payload) and `:2177-2195` (signed wire):

```cpp
std::vector<std::uint8_t> pl = claim_id;
auto put64 = [&](std::uint64_t v){ for (int b=0;b<8;++b) pl.push_back((std::uint8_t)(v >> (8*b))); };
put64(w.id);
pl.push_back((std::uint8_t)(w.n >> 8)); pl.push_back((std::uint8_t)(w.n & 0xFF));
pl.push_back(0xC1);   // claim-decree marker
...
if (explorer::g_decree_law == "content") {
    std::uint8_t r32[32] = {};
    if (!w.result_bytes.empty()) std::memcpy(r32, w.result_bytes.data(), 32);
    pl = usefulwork::claim_decree_extend(pl, pcid0, w.ic, r32);
}
handle_decree(pl);
...
const auto sig = msscvote::sign_vote(g_own_share, pl);
std::uint64_t ax[6], ay[6];
if (threshold::g1::to_affine(sig, ax, ay)) {
    for (int i = 0; i < 6; ++i) for (int b = 7; b >= 0; --b) wire.push_back((std::uint8_t)((ax[i] >> (8 * b)) & 0xFF));
    for (int i = 0; i < 6; ++i) for (int b = 7; b >= 0; --b) wire.push_back((std::uint8_t)((ay[i] >> (8 * b)) & 0xFF));
    for (int i = 7; i >= 0; --i) wire.push_back((std::uint8_t)(((std::uint64_t)g_self_member >> (8 * i)) & 0xFF));
}
```

- The signed message is exactly the 139-byte decree. The member id is appended outside the signature.
- The signature is `sign_vote`, the vote-signing primitive over the same key share (`include/hsma/msscvote.hpp:56-59`).
- If `to_affine` fails the wire stays 139 bytes and is still gossiped (`:2187-2193` does not check the size).
- The decree carries `pcid0` (v1) only; `cid_v2` and the model cid are never on the wire.
- A 0-credit duplicate still folds and gossips a decree: the fold block is gated only on `!journal_refused_l` (`:2143`), which is set only when the journal write fails (`:2054`). A receiver that has not yet seen the first decree will mark the content as settled by the duplicate's node.

### 4.2 Receiver

`tools/epoch_node.cpp:3070-3098`:

```cpp
std::vector<std::uint8_t> inner = msg.payload;
std::uint64_t signed_member = 0;
if (explorer::g_decree_law == "content" && msg.payload.size() == 243 && msg.payload[42] == usefulwork::CLAIM_DECREE_TYPE) {
    ...
    for (const auto& [jid, Yj] : g_members) if (jid == mem) { Y = &Yj; break; }
    const auto sigma = threshold::g1::from_affine(ax, ay);
    std::vector<std::uint8_t> pre(msg.payload.begin(), msg.payload.begin() + 139);
    if (Y && msscvote::verify_vote_member(sigma, pre, *Y)) {
        signed_member = mem;
        inner = pre;
    } else {
        ++explorer::g_content_decrees_badsig;
        ...
        inner.clear();
    }
}
if (!inner.empty() && handle_decree(inner, true, peer_fds[i], signed_member)) {
```

`handle_decree`, `tools/epoch_node.cpp:795-830`:

```cpp
if (seen_or_add(payload)) { std::printf("[decree] duplicate entry - skipped\n"); return false; }
if (payload.size() < 32) return false;
...
if (from_wire && explorer::g_decree_law == "content" && payload.size() >= 43 && payload[42] == usefulwork::CLAIM_DECREE_TYPE) {
    ++explorer::g_content_decrees_received;
    std::array<std::uint8_t, 32> ric{}; std::uint64_t rwid = 0; unsigned rn = 0;
    if (!usefulwork::claim_decree_content(payload, rcid, &ric, &rwid, &rn)) {
        ++explorer::g_content_decrees_dropped;
        ...
        return false;
    }
    ++explorer::g_content_decrees_bound;
    is_bound_claim = true;
    rmark_member = signed_member ? signed_member
                  : ((fd >= 0 && g_fd_member.count(fd)) ? g_fd_member[fd] : 0);
    if (rmark_member == 0) {
        ++explorer::g_content_decrees_unattributed;
        ...
        return false;
    }
}
```

The mark, `:887-891`: `explorer::mark_content_remote(rcid, rmark_member, current_epoch, rclaim)`, which writes `g_content_settled[cid] = CONTENT_REMOTE` (`explorer.hpp:644-649`).

### 4.3 Replay fields present in the decree

| Field | Present? | Evidence |
|---|---|---|
| Nonce | No | 139-byte layout has no such field (`usefulwork.hpp:180-195`) |
| Sequence number | No | `work_id` is node-local and not checked against any per-member counter |
| Epoch | No | receiver stamps its own `current_epoch` at arrival (`tools/epoch_node.cpp:891`) |
| Timestamp | No | none in payload or wire |
| Chain tip / previous decree | No | the decree is not chained to other decrees |
| Member id in signed preimage | No | appended after the signature (`:2185`); verified only by pairing against `g_members[claimed]` |
| Domain tag in signed preimage | No | section 4.7 |

The only replay defence is `seen_or_add`, `tools/epoch_node.cpp:734-742`:

```cpp
static std::vector<std::uint64_t> seen_fps;
static bool seen_or_add(const std::vector<std::uint8_t>& p) {
    std::uint64_t h = 1469598103934665603ull;
    for (std::uint8_t b : p) { h ^= b; h *= 1099511628211ull; }
    for (std::uint64_t f : seen_fps) if (f == h) return true;
    seen_fps.push_back(h);
    if (seen_fps.size() > 256) seen_fps.erase(seen_fps.begin());
    return false;
}
```

Properties that matter for replay:

- It is a 64-bit FNV-1a fingerprint, not a cryptographic hash.
- It is a 256-entry FIFO, shared with epoch headers (`tools/epoch_node.cpp:3056`) and local synthetic decrees (`:1511`), and it is never cleared (the only writes are at `:739-740`).
- The fingerprint is added before any validation (`:799` precedes `:800-830`), so dropped or malformed decrees still consume slots.

### 4.4 Is the same signed decree accepted twice?

**Within the last 256 seen messages: no.** `handle_decree` returns false at `:799`; the decree is not folded, not marked and not re-gossiped (`:3092`).

**After eviction: yes.** The same 139-byte payload (same signature, same member) is processed as new: folded at `:835-839` and `:873-875`, counted at `:880`, and absorbed into the epoch accumulator at `:914-915`. Eviction is cheap to force: an attacker sends 256 arbitrary decree messages (each adds a fingerprint at `:799`, valid or not) and then replays any earlier signed decree. It is also reached without an attacker, because the store-and-forward window (`g_recent_content_decrees`, 256 signed decrees, `:212-229`, sent on every new connection at `:1313`, `:1621`, `:2355`) is the same size as the dedup FIFO but the FIFO is shared with unrelated traffic **[inference]**.

A second effect of a replayed foreign decree: `mark_content_remote` returns 0 for content already present (`explorer.hpp:647`), and the caller then reports a conflict for any member other than itself (`tools/epoch_node.cpp:899-905`), incrementing `g_content_conflicts`. A replay therefore produces a false "settled locally AND announced by member" report.

### 4.5 Is a decree for a stale epoch accepted?

There is no such thing as a stale decree in the current law, because the decree does not name an epoch. A decree is folded into whatever epoch the receiver is in when it arrives. Replaying old decrees to peers in later epochs is the intended behaviour of store-and-forward (`:209-211`). Compare the uptime receipt, whose preimage carries the epoch and which is dropped when stale (`include/hsma/msscvote.hpp:283-285`).

### 4.6 Is a decree signed by a non-committee member accepted?

- A member id not in `g_members` is rejected ("bad signature or unknown member", `:3085-3090`).
- `g_members` is filled once at boot from the epoch-0 deal (`:1164-1175`) and is never updated. `rotate_dkg()` writes a different transcript (`g_dkg`, `:553-566`); signing still uses the boot share `g_own_share` (`:1202`, `:2180`). So a boot-committee member is accepted at every epoch, and the rotated committee is never consulted for decrees.
- The member id is self-assigned by listening port: `g_self_member = (my_port == p2p::DEFAULT_PORT) ? 1 : 2;` (`:1201`). Every node on a non-default port signs as member 2, so "member 2" does not identify one node.
- The boot polynomial is public. The deal derives its coefficients from `sha256d("HSM_DKG_V1" || le64(0))` (`include/hsma/threshold/dkg_vss.hpp:38-71`), so any party can compute every member's share and produce a valid decree signature for any member id **[inference; not executed]**. The source acknowledges this at `tools/epoch_node.cpp:88-89` ("the poly is a PUBLIC test constant") and DEF-445 ("a member key is Sybil-open in the testnet").
- **The signature is optional.** The signature branch runs only for a 243-byte payload (`:3072`). A 139-byte unsigned bound decree skips it, reaches `handle_decree` with `signed_member = 0`, and is attributed to the transport identity `g_fd_member[fd]` (`:823-824`). That map is populated when a peer's vote verifies (`:2705-2709`). So an unsigned decree from any peer that has had one vote accepted is folded and marks the content settled-remotely, which makes the victim refuse that content with 409 (`explorer.hpp:1510-1515`) and settle 0 (`usefuldemand.hpp:343`). DEF-445's "an UNSIGNED bound decree was dropped" was measured for a sender with no vote identity. The underlying exposure ("the mark still rests on the settler's word") is recorded in DEF-445 as not yet fixed.

### 4.7 Domain separation of the signature

All four signed message kinds use the same key share and the same hash-to-curve (`include/hsma/threshold/h2g1.hpp:15-28`: SHA-256 over `"HSM_H2G1_v1"` || le32(message length) || message || le32(counter)).

| Message | Length | Tag | Epoch | Member id in preimage | Defined at |
|---|---|---|---|---|---|
| Content decree | 139 | none | none | no | `tools/epoch_node.cpp:2179-2180` |
| Vote | 108 | none | yes (be32) | no | `include/hsma/msscvote.hpp:40-53` |
| Order lock | 52 | `HSM_ORDERLOCK_V1` | yes | no | `msscvote.hpp:212-220` |
| Uptime receipt | 36 | `HSM_UPTIME_RCPT1` | yes | no | `msscvote.hpp:298-309` |

No explicit tag separates a decree signature from a vote signature. Confusion between roles is prevented only because the four messages have different fixed lengths and the hash-to-curve prefixes the length. Within a role, nothing in the decree preimage binds it to an epoch, a committee, a chain tip or a signer, so the same bytes always produce the same signature and a retransmission is indistinguishable from a replay.

---

## 5. Findings

Severity reflects impact on the identity laws and decree binding as read in the source; none was exploited or executed.

| ID | Severity | Finding | Where |
|---|---|---|---|
| F1 | High | Decree replay protection is a 256-entry non-cryptographic FIFO populated before validation and never reset; 256 messages evict all honest fingerprints and a replayed signed decree is folded again. | `tools/epoch_node.cpp:734-742`, `:799` |
| F2 | High | The decree carries no epoch, nonce, sequence or timestamp; it is folded into the current epoch on arrival. | `usefulwork.hpp:180-195`; `epoch_node.cpp:891` |
| F3 | High | The signature is bypassable: an unsigned 139-byte bound decree is accepted and marks content when the peer has a verified vote identity. | `epoch_node.cpp:3072`, `:823-824` |
| F4 | High (testnet, acknowledged) | Signing shares derive from a public seed, so a decree signature does not authenticate the member; the member id is also self-assigned by port. | `dkg_vss.hpp:38-71`; `epoch_node.cpp:88-89`, `:1201` |
| F5 | Medium | No domain tag in the decree's signed preimage; separation from votes rests on length alone. The vote preimage also has no tag. | `epoch_node.cpp:2179-2180`; `msscvote.hpp:40-53` |
| F6 | Medium | The decree-signing committee is the boot committee for the life of the process; DKG rotation does not affect decree keys. | `epoch_node.cpp:1164-1175`, `:536-570` |
| F7 | Medium | The strict settlement law takes the v1 identity as an unverified caller argument; omitting it silently disables the model-independent dedup. | `usefuldemand.hpp:336-343` |
| F8 | Medium | `cid_v2` includes a model cid that can contain affine parameters not used by the GEMM, contrary to CA-R418; after P20 it is shadowed on the node path. | `usefuldemand.hpp:171-188`; `epoch_node.cpp:2073-2075` |
| F9 | Low | Identity is byte-exact; transposed operands perform the same products under a new identity **[inference]**. | `explorer.hpp:1177-1181`; `usefulwork.hpp:93-106` |
| F10 | Low | A 0-credit duplicate still folds and gossips a signed content decree. | `epoch_node.cpp:2143-2195` |
| F11 | Low | A replayed foreign decree is reported as a CONFLICT. | `explorer.hpp:647`; `epoch_node.cpp:899-905` |
| F12 | Low | Model registration checks only the length of the weight bytes, not canonicality, although the error text promises canonical elements; a non-canonical registration returns `registered:true` and can never bind. | `explorer.hpp:1838-1841`, `:1891` |
| F13 | Low | Model and dataset registries are not journalled; they are lost on restart while settled content stays refused. | `explorer.hpp:664-690` |
| F14 | Low | The claim-id law is implemented three times with no shared function. | `verifier.hpp:65-78`; `epoch_node.cpp:2144-2152`; `usefulwork.hpp:217-224` |
| F15 | Low | Four domain-tag comments state wrong lengths: "20 bytes" for the 18-byte `MODEL/v1` and `MODEL/v2`, "21 bytes" for the 18-byte `BATCH/v1`, "23 bytes" for the 20-byte `DATASET/v1`. The code uses `sizeof`, so behaviour is correct. | `usefuldemand.hpp:70`, `:102`, `:122`, `:148` |
| F16 | Low | Stale comments: the header still describes a 75-byte content decree; the settlement comment says `n(4)` where the code writes 2 bytes. | `usefulwork.hpp:176-177`; `explorer.hpp:286-288`; `epoch_node.cpp:1794` |
| F17 | Low | `n` is encoded three ways across one decree's identities: le32 (cid), le64 (claim id), be16 (wire). | `usefulwork.hpp:98-102`, `:218-219`, `:212` |
| F18 | Info | The epoch-completion block in `handle_decree` follows an unconditional `return true;` and is unreachable. | `epoch_node.cpp:918-970` |
| F19 | Info | The legacy mcommit `model_id` binding is stored but read by no settlement, identity or decree code. | `explorer.hpp:1678`; `:117-118` |

---

## 6. Suggested write-down for the P20 law text

Notation: `le32`/`le64` = unsigned little-endian; `be16` = unsigned big-endian; `le(X)` = concatenation, row-major, of the 32-byte canonical little-endian encodings of the field elements of `X`; `H` = SHA-256 (`digest::sha256`).

1. `ic = H(le(A) || le(B))`. No tag. Length 2·n²·32.
2. `result_bytes = le(C)`; `result32 = result_bytes[0..32)`, the encoding of `C[0][0]`. Not a digest.
3. `work_id` = node-local counter starting at 1, allocated after admission.
4. `claim_id = H(le64(work_id) || le64(n) || ic || result32)`. No tag. Length 80.
5. `cid = H("HSMA/POUW/WORK-CONTENT/v1" || le32(n) || ic)`. Length 61. This is the single identity deciding credit and refusal.
6. `model_cid = H("HSMA/POUW/MODEL/v1" || le32(n) || a_raw)` or, with affine parameters, `H("HSMA/POUW/MODEL/v2" || le32(n) || a_raw || gamma_raw || beta_raw)`.
7. `batch_cid = H("HSMA/POUW/BATCH/v1" || b_bytes)`; `dataset_cid = H("HSMA/POUW/DATASET/v1" || le32(n) || le64(count) || batch_cid[0] || ... || batch_cid[count-1])`.
8. `cid_v2 = H("HSMA/POUW/WORK-CONTENT/v2" || le32(n) || ic || model_cid)`. Length 93. Secondary registry; shadowed by 5 for refusal.
9. Decree = `claim_id || le64(work_id) || be16(n) || 0xC1 || cid || ic || result32`. Length 139.
10. Fold element = `claim_id` read as a little-endian integer if it is below the field modulus, otherwise the first `H("HSM_DECREE_MAP_v1|" || claim_id || le64(nonce))`, nonce from 0, that is.
11. Wire = `decree || sigma || member`, where `sigma` is the member's BLS partial signature on the 139 decree bytes and `member` is 8 bytes big-endian. Length 243.

Items 1, 4, 9, 10 and 11 are the ones a fix for sections 4.4-4.7 would change (an explicit tag, the epoch, the chain tip and the member id inside the signed bytes).

---

## 7. Limits of this audit

- No code was executed; F4, F9 and the eviction-replay path in F1 are derived by reading and should be confirmed by a live probe before being treated as measured.
- The pre-P20 reproduction of "6 registrations, 1 GEMM, 6 credits" was not re-derived. The 409 door was already v1-first in the P19 tree (`git show 855bdd5^:include/hsma/explorer.hpp` lines 1200-1230), so the reproduction must have bypassed the door or the registry; the current settlement law closes the settlement path regardless.
- `include/hsma/usefulchain.hpp` chain commitments, the epoch-header settlement tail and the stake deposit path were not audited beyond their interaction with the content identities.
- Python mirrors under `examples/` were located but not checked byte-for-byte against the C++ definitions.
