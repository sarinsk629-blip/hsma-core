// HSMA :: decree_sign.cpp - P21 (DEF-450): signs an authenticated content decree
// (the content-v2 wire form) with the test committee's member share, for the
// fleet experiment's live gates. The test DKG deal is deterministic (beacon-
// seeded), so the same (n, t) reproduces the member keys the nodes boot with.
// usage: decree_sign <decree139.hex> <epoch> <member> <tip32.hex> <n> <t>  -> prints 300-byte wire hex
#include <hsma/usefulwork.hpp>
#include <hsma/msscvote.hpp>
#include <hsma/threshold/dkg_vss.hpp>
#include <hsma/threshold/dkg.hpp>
#include <cstdio>
#include <string>
#include <vector>
using namespace hsma;

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static std::vector<std::uint8_t> unhex(const std::string& h) {
    std::vector<std::uint8_t> out;
    for (std::size_t i = 0; i + 1 < h.size(); i += 2)
        out.push_back((std::uint8_t)((hexval(h[i]) << 4) | hexval(h[i + 1])));
    return out;
}

int main(int argc, char** argv) {
    if (argc < 7) { std::fprintf(stderr, "usage: decree_sign <decree139.hex> <epoch> <member> <tip32.hex> <n> <t>\n"); return 2; }
    const auto dec = unhex(argv[1]);
    const std::uint32_t epoch = (std::uint32_t)std::strtoul(argv[2], nullptr, 10);
    const std::uint64_t member = std::strtoull(argv[3], nullptr, 10);
    const auto tip = unhex(argv[4]);
    const std::uint64_t n = std::strtoull(argv[5], nullptr, 10);
    const std::uint64_t t = std::strtoull(argv[6], nullptr, 10);
    if (dec.size() != usefulwork::CLAIM_DECREE_CONTENT_LEN || tip.size() != 32) { std::fprintf(stderr, "bad input length\n"); return 2; }
    threshold::vss::Transcript T;
    if (!threshold::vss::deal(T, 0, n, t, nullptr)) { std::fprintf(stderr, "deal failed\n"); return 2; }
    if (member < 1 || member > T.n) { std::fprintf(stderr, "member out of range\n"); return 2; }
    const auto S = threshold::dkg::share_for(T.f, member);
    const auto pre = usefulwork::decree_v2_preimage(epoch, member, tip.data(), dec);
    const auto sig = msscvote::sign_vote(S, pre);
    std::uint64_t ax[6], ay[6];
    if (!threshold::g1::to_affine(sig, ax, ay)) { std::fprintf(stderr, "to_affine failed\n"); return 2; }
    std::vector<std::uint8_t> wire = pre;
    for (int i = 0; i < 6; ++i) for (int b = 7; b >= 0; --b) wire.push_back((std::uint8_t)((ax[i] >> (8 * b)) & 0xFF));
    for (int i = 0; i < 6; ++i) for (int b = 7; b >= 0; --b) wire.push_back((std::uint8_t)((ay[i] >> (8 * b)) & 0xFF));
    // sanity: the signature must verify against the member's own key
    if (!msscvote::verify_vote_member(sig, pre, T.Y[member])) { std::fprintf(stderr, "self-verify FAILED\n"); return 1; }
    for (std::uint8_t b : wire) std::printf("%02x", b);
    std::printf("\n");
    return 0;
}
