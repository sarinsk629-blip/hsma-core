// HSMA :: fuzz_proofserde.cpp - P16: the CONTINUOUS fuzzing harness for the
// external-proof parser (the external review's recommendation: "a conformance
// suite of malformed inputs is not the same as continuous coverage-guided
// fuzzing... run libFuzzer or AFL++ against the parser, with
// AddressSanitizer and UndefinedBehaviorSanitizer").
//
// The step79 fuzz wall pins KNOWN malformed classes; THIS harness lets an
// unknown-input search explore the parse path continuously. Build it with
// clang + libFuzzer (the CMake option HSMA_BUILD_FUZZERS, clang-only):
//
//   cmake -B build-fuzz -G Ninja -DCMAKE_CXX_COMPILER=clang++ \
//         -DCMAKE_CXX_FLAGS="-fsanitize=address,fuzzer" -DHSMA_BUILD_FUZZERS=ON
//   cmake --build build-fuzz --target fuzz_proofserde
//   mkdir corpus && ./build-fuzz/fuzz_proofserde corpus -max_len=8192 -runs=2000000
//
// The harness treats every input as a candidate proofserde v1 blob and
// requires: the parse either refuses (ok == false, named error) or produces
// a GemmProofV2 whose shape fields are CONSISTENT (the DEF-432 law: tnv ==
// kdim(inner), degrees 2, the exact blob length). A crash, a sanitizer
// report, an allocation blowup, or an accepted-but-inconsistent parse is a
// finding. The in-process postconditions run the same shape law the node's
// admission relies on.
//
// Honest scope: this is the tooling, not a verdict — a fuzz run's value is
// the wall-clock thrown at it. The ASan+UBSan build of step79/step80 is the
// always-on sanitizer evidence; this harness is for continuous campaigns.
#include <hsma/proofserde.hpp>
#include <hsma/pouw.hpp>
#include <cstdint>
#include <cstring>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size > 8192) return 0;   // the admission cap is 1 MiB; the harness caps lower for speed
    const auto pr = hsma::proofserde::parse_gemm_proof_v2(data, size);
    if (!pr.ok) return 0;        // refusal: the expected outcome for junk
    // ACCEPTED: the DEF-432 law's postconditions MUST hold for any accepted
    // parse (the node's admission depends on them).
    const unsigned expect_nv = hsma::pouw::kdim(pr.P.inner);
    if (pr.P.T.nv != expect_nv || pr.P.O.nv != expect_nv) __builtin_trap();
    if (pr.P.T.d != 2 || pr.P.O.d != 2) __builtin_trap();
    // the transcript vectors must be exactly the derived sizes (no hidden
    // over-allocation survived the parse)
    if (pr.P.T.claims.size() != (std::size_t)expect_nv + 1
        || pr.P.T.evals.size() != (std::size_t)expect_nv
        || pr.P.T.r.size() != (std::size_t)expect_nv) __builtin_trap();
    if (pr.P.O.claims.size() != (std::size_t)expect_nv + 1
        || pr.P.O.evals.size() != (std::size_t)expect_nv) __builtin_trap();
    // the exact-length law: the blob length is a pure function of the dims
    const std::uint64_t expect_len = 221ull + 32ull * (5ull * pr.P.T.nv + 4ull * pr.P.O.nv + 6ull);
    if ((std::uint64_t)size != expect_len) __builtin_trap();
    return 0;
}
