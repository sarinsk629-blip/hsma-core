#pragma once
// HSMA :: pouw/model_commit.hpp - P5-G: ModelCommit schema (AI stack Layer 4), v2.
// Binds a submitted workload to a registered model:
//   digest = SHA-256("HSM_MDL_v2|" || le64(len) || weight bytes)   collision-resistant
//   C      = SHA-256("HSM_MDL_COMMIT_v2|" || digest || le64(r))    a hash commitment
// Registration: the model owner publishes (model_id, C). Workloads must carry an
// OPENING (the digest + r) that recomputes C — otherwise the submission is rejected
// as "not this model". The node computes the digest from the SUBMITTED bytes.
//
// WHAT CHANGED (DEF-481, external review 2027-01-02). The v1 commitment was
// C = digest + r*g mod 2^61-1: with g public, r was solvable for ANY digest
// (r = (C - digest) * g^-1), so the commitment bound nothing — a workload could
// be opened to any registered model. The v1 digest was also a sum of 64-bit
// block hashes modulo 2^61-1, an additive structure whose second preimage costs
// about 2^32 hash evaluations (meet in the middle on two blocks). v2 uses SHA-256
// for both; the binding rests on second-preimage resistance. There is no hiding
// claim: the commitment never hid the digest (the opening is published with
// every workload).
//
// SCOPE. This is the node's optional declared-model admission gate. The binding
// that settlement re-derives is the content identity of the registered bytes
// (model_cid, SHA-256; DEF-427).

#include <hsma/sha256.hpp>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace hsma::pouw::mcommit {

using Digest32 = std::array<std::uint8_t, 32>;

// ---- The weight digest: SHA-256 over the model's weight bytes (domain-separated) ----
inline Digest32 weight_digest(const std::uint8_t* weights, std::size_t n) {
    static constexpr char TAG[] = "HSM_MDL_v2|";
    digest::Sha256 h;
    h.update(reinterpret_cast<const std::uint8_t*>(TAG), sizeof(TAG) - 1);
    std::uint8_t len[8];
    const std::uint64_t ln = (std::uint64_t)n;
    for (int i = 0; i < 8; ++i) len[i] = (std::uint8_t)(ln >> (8 * i));
    h.update(len, 8);
    if (n) h.update(weights, n);
    Digest32 out{};
    std::uint8_t d[32];
    h.finish(d);
    for (int i = 0; i < 32; ++i) out[i] = d[i];
    return out;
}

// ---- The commitment: C = SHA-256("HSM_MDL_COMMIT_v2|" || digest || le64(r)) ----
// Opening check: C recomputes from (digest, r) exactly; no other pair recomputes
// it without a SHA-256 second preimage.
struct Commitment {
    Digest32 C{};
    bool operator==(const Commitment& o) const noexcept { return C == o.C; }
    bool operator!=(const Commitment& o) const noexcept { return !(*this == o); }
};

inline Commitment commit(const Digest32& digest, std::uint64_t r) {
    static constexpr char TAG[] = "HSM_MDL_COMMIT_v2|";
    digest::Sha256 h;
    h.update(reinterpret_cast<const std::uint8_t*>(TAG), sizeof(TAG) - 1);
    h.update(digest.data(), digest.size());
    std::uint8_t rle[8];
    for (int i = 0; i < 8; ++i) rle[i] = (std::uint8_t)(r >> (8 * i));
    h.update(rle, 8);
    Commitment out;
    std::uint8_t d[32];
    h.finish(d);
    for (int i = 0; i < 32; ++i) out.C[i] = d[i];
    return out;
}

// Opening check: does (digest, r) open commitment C?
inline bool opens(const Commitment& C, const Digest32& digest, std::uint64_t r) {
    return commit(digest, r) == C;
}

inline std::string to_hex(const Digest32& d) {
    static const char* hx = "0123456789abcdef";
    std::string s;
    s.reserve(64);
    for (int i = 0; i < 32; ++i) { s += hx[d[i] >> 4]; s += hx[d[i] & 15]; }
    return s;
}

// ---- The registry: model_id -> commitment ----
struct RegisteredModel { std::uint64_t model_id; Commitment C; };

class Registry {
public:
    bool register_model(std::uint64_t model_id, const Commitment& C) {
        if (reg_.count(model_id)) { std::printf("[mcommit] model %llu already registered\n", (unsigned long long)model_id); return false; }
        reg_[model_id] = C;
        std::printf("[mcommit] model %llu registered (C=%s)\n", (unsigned long long)model_id, to_hex(C.C).c_str());
        return true;
    }
    // THE BINDING: a workload claims model_id and carries an opening; reject anything else.
    bool workload_admitted(std::uint64_t model_id, const Digest32& digest, std::uint64_t r) const {
        auto it = reg_.find(model_id);
        if (it == reg_.end()) { std::printf("[mcommit] unknown model %llu — REJECTED\n", (unsigned long long)model_id); return false; }
        if (!opens(it->second, digest, r)) {
            std::printf("[mcommit] WORKLOAD REJECTED: opening does not match model %llu's commitment\n",
                (unsigned long long)model_id);
            return false;
        }
        std::printf("[mcommit] workload ADMITTED for model %llu (binding verified)\n",
            (unsigned long long)model_id);
        return true;
    }
    std::size_t size() const { return reg_.size(); }
    // Phase 6.20 (DEC-s4): read-only enumeration for the /models discovery
    // route. The map itself stays private — callers get the committed view.
    const std::map<std::uint64_t, Commitment>& entries() const { return reg_; }
private:
    std::map<std::uint64_t, Commitment> reg_;
};

} // namespace hsma::pouw::mcommit
