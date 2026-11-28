// HSMA :: committee_cfg.hpp - P8: the ONE committee-config law.
//
// Extracted from epoch_node.cpp so the parse + validation laws have ONE
// definition that conformance can drive (CA-R375's pattern: the node and
// the test share a single source; a law that lives only in a tool's static
// function is a law nobody can regress-test).
//
// WHAT THIS FILE OWNS:
//   a) the [[member]] subset parser (the shipped committee.toml syntax -
//      standard TOML array-of-tables; DEF-416's honesty pass kept the
//      fleet's existing file form);
//   b) the roster law: threshold arithmetic via the ONE parameter law
//      (threshold::vss::config_ok) + unique ids + positive weights.
//      DEF-420: the old loader inlined its OWN arithmetic (2t > n STRICT),
//      which refused exactly the capstone shape the DKG law names valid
//      (224/112 — config_ok says 2*112 >= 224 holds; the inline copy said
//      224 <= 224 is fatal). Two laws disagreed, so the production
//      committee could not boot. The loader now DELEGATES: one law, one
//      definition, and the capstone boots.
#pragma once
#include <hsma/threshold/dkg_vss.hpp>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace hsma::committee_cfg {

struct CfgMember {
    std::uint64_t id = 0, weight = 0;
    std::string endpoint, op;
};

// ---- the parser (the [[member]] minimal-TOML subset, zero deps) ------------
inline std::vector<CfgMember> load_committee_config(const char* path,
                                                    std::uint64_t& t_out) {
    std::vector<CfgMember> out; t_out = 0;
    FILE* f = std::fopen(path, "r");
    if (!f) return out;                       // no file -> caller keeps defaults
    char line[512];
    CfgMember cur{}; bool in_member = false;
    while (std::fgets(line, sizeof line, f)) {
        std::string L(line);
        // strip comments + whitespace
        auto hash = L.find('#'); if (hash != std::string::npos) L = L.substr(0, hash);
        // trim
        const auto b = L.find_first_not_of(" \t\r\n");
        if (b == std::string::npos) continue;
        L = L.substr(b, L.find_last_not_of(" \t\r\n") + 1);
        auto kv = [&](const std::string& key)->std::string{
            auto e = L.find(key + " ="); if (e == std::string::npos || e != 0) return "";
            auto v = L.substr(e + key.size() + 2);
            auto q1 = v.find('"');
            if (q1 != std::string::npos) { auto q2 = v.find('"', q1+1); return v.substr(q1+1, q2-q1-1); }
            auto h = v.find('#'); if (h != std::string::npos) v = v.substr(0, h);
            while (!v.empty() && (v.back()==' '||v.back()=='\r')) v.pop_back();
            return v;
        };
        if (L.rfind("[[member]]", 0) == 0) {
            if (in_member && cur.id) out.push_back(cur);
            cur = CfgMember{}; in_member = true; continue;
        }
        if (L.rfind("threshold_t", 0) == 0) t_out = std::strtoull(kv("threshold_t").c_str(), nullptr, 10);
        if (!in_member) continue;
        if (L.rfind("id", 0) == 0)       cur.id = std::strtoull(kv("id").c_str(), nullptr, 10);
        if (L.rfind("weight", 0) == 0)   cur.weight = std::strtoull(kv("weight").c_str(), nullptr, 10);
        if (L.rfind("endpoint", 0) == 0) cur.endpoint = kv("endpoint");
        if (L.rfind("operator", 0) == 0) cur.op = kv("operator");
    }
    if (in_member && cur.id) out.push_back(cur);
    std::fclose(f);
    // DEF-416: the config HONESTY law — placeholder endpoints are named AS
    // placeholders, never silently treated as dialable peers.
    for (const auto& m : out) {
        if (m.endpoint.empty() ||
            m.endpoint.find("YOUR.") != std::string::npos ||
            m.endpoint.find("ANCHOR_IP") != std::string::npos)
            std::printf("[config] member %llu endpoint '%s' is a PLACEHOLDER - not dialable\n",
                (unsigned long long)m.id, m.endpoint.c_str());
    }
    return out;
}

// ---- the roster law (DEF-420: DELEGATES the threshold arithmetic) --------
// unique ids, positive weights, and vss::config_ok(n, t) — the SAME function
// the DKG deal runs. Returns false for any roster the node must refuse.
inline bool roster_law_ok(const std::vector<CfgMember>& members,
                          std::uint64_t n, std::uint64_t t) noexcept {
    if (!threshold::vss::config_ok(n, t)) return false;
    for (std::size_t i = 0; i < members.size(); ++i) {
        if (members[i].weight == 0) return false;
        for (std::size_t j = i + 1; j < members.size(); ++j)
            if (members[i].id == members[j].id) return false;
    }
    return true;
}

} // namespace hsma::committee_cfg
