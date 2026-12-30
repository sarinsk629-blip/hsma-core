// HSMA :: mutation_driver.cpp - P21 (DEF-449): the C++ side of the mutation
// campaign. Reads a proofserde v1 blob + three hex arrays, runs the REAL
// verify_gemm_v2 on them, exits 0 on ACCEPT and 1 on REJECT. The campaign
// (examples/pouw_experiment/mutation_campaign.py) drives it with every
// mutated blob and compares against the independent Python verifier.
// usage: mutation_driver <blob> <a.hex> <b.hex> <c.hex> [sponge|sha2]
#include <hsma/pouw.hpp>
#include <hsma/proofserde.hpp>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
using namespace hsma;

static std::vector<fp::fe> hex_to_fe(const std::string& h) {
    std::vector<fp::fe> out;
    for (std::size_t i = 0; i + 64 <= h.size(); i += 64) {
        std::uint8_t b[32];
        for (int k = 0; k < 32; ++k) {
            unsigned v;
            std::sscanf(h.substr(i + (31 - k) * 2, 2).c_str(), "%x", &v);
            b[k] = (std::uint8_t)v;
        }
        auto r = fp::fe_from_le_bytes(reinterpret_cast<const std::byte*>(b));
        if (!r.ok) { std::fprintf(stderr, "non-canonical input element\n"); std::exit(1); }
        out.push_back(r.value);
    }
    return out;
}

int main(int argc, char** argv) {
    if (argc < 5) { std::fprintf(stderr, "usage: mutation_driver <blob> <a.hex> <b.hex> <c.hex> [law]\n"); return 2; }
    if (argc >= 6) pouw::g_challenge_law = argv[5];
    std::ifstream fb(argv[1], std::ios::binary);
    std::vector<std::uint8_t> blob((std::istreambuf_iterator<char>(fb)), std::istreambuf_iterator<char>());
    std::ifstream fa(argv[2]), fbb(argv[3]), fc(argv[4]);
    std::stringstream sa, sb, sc; sa << fa.rdbuf(); sb << fbb.rdbuf(); sc << fc.rdbuf();
    auto strip = [](std::string s) { std::string o; for (char c : s) if (!std::isspace((unsigned char)c)) o += c; return o; };
    const auto A = hex_to_fe(strip(sa.str()));
    const auto B = hex_to_fe(strip(sb.str()));
    const auto C = hex_to_fe(strip(sc.str()));
    const auto pr = proofserde::parse_gemm_proof_v2(blob.data(), blob.size());
    if (!pr.ok) { std::printf("REJECT parse: %s\n", pr.error); return 1; }
    if (pouw::verify_gemm_v2(pr.P, A, B, C)) { std::printf("ACCEPT\n"); return 0; }
    std::printf("REJECT verify\n");
    return 1;
}
