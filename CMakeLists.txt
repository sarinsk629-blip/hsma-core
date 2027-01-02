cmake_minimum_required(VERSION 3.24)
project(hsma LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# ARM64/Termux: prefer lld; fall back silently where unavailable.
include(CheckLinkerFlag)
check_linker_flag(CXX "-fuse-ld=lld" HAS_LLD)
if(HAS_LLD)
    add_link_options(-fuse-ld=lld)
endif()

# ---- The contract ---------------------------------------------------------
add_library(hsma_params INTERFACE)
target_include_directories(hsma_params INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_features(hsma_params INTERFACE cxx_std_20)
target_compile_options(hsma_params INTERFACE -Wall -Wextra -Wpedantic -Wno-pedantic -Werror)
# DEF-380 prevention, GLOBAL: shift-count-overflow is the precedence-bug
# tripwire (x >> 14 + EPS parsed as x >> (14+EPS)) — every target gets it as
# a hard error, not just hsma_params consumers.
add_compile_options(-Werror=shift-count-overflow)

# ---- DEC-090 lint is part of EVERY build ----------------------------------
find_program(BASH_PROG bash REQUIRED)
add_custom_target(lint_dec090
    COMMAND ${BASH_PROG} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check_no_fp.sh
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    COMMENT "DEC-090: enforcing float-free numeric core")
add_dependencies(hsma_params lint_dec090)

# ---- Identity probe (feeds the DEC-086 ledger bot) ------------------------
add_executable(params_probe src/params_probe.cpp)
target_link_libraries(params_probe PRIVATE hsma_params)

enable_testing()
add_test(NAME contract_identity COMMAND params_probe)

# ══ Step 2: generated constants + field/numeric kernels (DEC-102) ══
set(GEN_DIR ${CMAKE_SOURCE_DIR}/generated)  # P3-0a: the tracked home (CA-R189: one home)
file(MAKE_DIRECTORY ${GEN_DIR})

find_package(Python3 COMPONENTS Interpreter REQUIRED)

# ---- Phase 6.5: optional CUDA (GPU GEMM backend) ----
# Never mandatory: the phone and CI build the CPU reference path.
include(CheckLanguage)
check_language(CUDA)
if(CMAKE_CUDA_COMPILER)
  enable_language(CUDA)
  add_compile_definitions(HSMA_CUDA=1)
  message(STATUS "[gpu] CUDA toolchain found - GPU GEMM backend enabled")
else()
  message(STATUS "[gpu] no CUDA toolchain - CPU GEMM backend (reference)")
endif()

set(GEN_OUTPUTS
    ${GEN_DIR}/pallas_params_gen.hpp
    ${GEN_DIR}/vesta_params_gen.hpp
    ${GEN_DIR}/field_golden.hpp
    ${GEN_DIR}/rnte_golden.hpp)

set(GEN_OUTPUTS ${GEN_OUTPUTS}
    ${GEN_DIR}/poseidon_params_gen.hpp
    ${GEN_DIR}/domain_registry_gen.hpp
    ${GEN_DIR}/poseidon_golden.hpp)

add_custom_command(
    OUTPUT  ${GEN_OUTPUTS}
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/gen_run_new.py
            --out ${GEN_DIR}
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/scripts/gen_run_new.py
     ${CMAKE_CURRENT_SOURCE_DIR}/scripts/gen/steps/step14.py
     ${CMAKE_CURRENT_SOURCE_DIR}/scripts/gen/steps/step17.py
     ${CMAKE_CURRENT_SOURCE_DIR}/scripts/gen/steps/step31.py
     ${CMAKE_CURRENT_SOURCE_DIR}/scripts/gen/steps/step32.py
     ${CMAKE_CURRENT_SOURCE_DIR}/scripts/gen/steps/step33.py
     ${CMAKE_CURRENT_SOURCE_DIR}/scripts/gen/steps/step34.py
 
    COMMENT "[gen] deriving Montgomery constants + golden vectors (DEC-102)"
    VERBATIM)
add_custom_target(hsma_generated DEPENDS ${GEN_OUTPUTS})

add_library(hsma_fp INTERFACE)
target_include_directories(hsma_fp INTERFACE ${GEN_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(hsma_fp INTERFACE hsma_params)   # env contracts
target_compile_features(hsma_fp INTERFACE cxx_std_20)
add_dependencies(hsma_fp hsma_generated)               # regeneration is forced

add_library(hsma_numcore INTERFACE)
target_include_directories(hsma_numcore INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(hsma_numcore INTERFACE hsma_params)

add_executable(test_step2 conformance/test_step2.cpp)
target_link_libraries(test_step2 PRIVATE hsma_fp hsma_numcore)
add_dependencies(test_step2 hsma_generated)
add_test(NAME step2_conformance COMMAND test_step2)

add_executable(test_step3 conformance/test_step3.cpp)
target_link_libraries(test_step3 PRIVATE hsma_fp hsma_numcore)
add_dependencies(test_step3 hsma_generated)
add_test(NAME step3_conformance COMMAND test_step3)

# ══ Step 4: state vault (DEC-111..113) ══
set(GEN_OUTPUTS ${GEN_OUTPUTS} ${CMAKE_SOURCE_DIR}/generated/smt_golden.hpp)

add_library(hsma_smt INTERFACE)
target_include_directories(hsma_smt INTERFACE ${CMAKE_SOURCE_DIR}/generated
    ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(hsma_smt INTERFACE hsma_fp hsma_params)

add_executable(test_step4 conformance/test_step4.cpp)
target_link_libraries(test_step4 PRIVATE hsma_smt)
add_dependencies(test_step4 hsma_generated)
add_test(NAME step4_conformance COMMAND test_step4)

# ══ Step 5: mempool & transaction gate (DEC-119..122) ══
add_executable(test_step5 conformance/test_step5.cpp)
target_link_libraries(test_step5 PRIVATE hsma_smt)
add_dependencies(test_step5 hsma_generated)
add_test(NAME step5_conformance COMMAND test_step5)



# ══ Step-5 diagnostic instrument (self-authenticating: prints VERDICT:) ══
add_executable(diag_step5 conformance/diag_step5.cpp)
target_link_libraries(diag_step5 PRIVATE hsma_smt)
add_dependencies(diag_step5 hsma_generated)

# ══ Step 6: MSSC automaton (DEC-136..139) ══
set(GEN_OUTPUTS ${GEN_OUTPUTS} ${GEN_DIR}/consensus_golden.hpp)

add_executable(diag_step6 conformance/diag_step6.cpp)
target_link_libraries(diag_step6 PRIVATE hsma_fp)
add_dependencies(diag_step6 hsma_generated)

add_executable(test_step6 conformance/test_step6.cpp)
target_link_libraries(test_step6 PRIVATE hsma_fp)
add_dependencies(test_step6 hsma_generated)
add_test(NAME step6_conformance COMMAND test_step6)

# == Step 7: threshold scalar module F_r (DEC-181..184) ==
add_executable(test_step7 conformance/test_step7.cpp)
target_include_directories(test_step7 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step7_conformance COMMAND test_step7)

# == Step 8: G1 promotion (DEC-185..188) ==
add_executable(test_step8 conformance/test_step8.cpp)
target_include_directories(test_step8 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step8_conformance COMMAND test_step8)

# == Step 9: threshold protocol layer (DEC-189..192) ==
add_executable(test_step9 conformance/test_step9.cpp)
target_include_directories(test_step9 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step9_conformance COMMAND test_step9)

# == Step 10: F_q2 + E twist (DEC-193..196) ==
add_executable(test_step10 conformance/test_step10.cpp)
target_include_directories(test_step10 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step10_conformance COMMAND test_step10)

# == Step 10-B: pairing layer (DEC-197..199) ==
add_executable(test_step10b conformance/test_step10b.cpp)
target_include_directories(test_step10b PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step10b_conformance COMMAND test_step10b)

# == Step 11: sim_beacon retirement (DEC-200) - values-only swap, no new target. ==
# == test_step6/diag_step6/test_step9 migrated to threshold::beacon; consensus  ==
# == goldens regenerated with HSM_BEACON_V1 (beacon feeds the sampler seed).  ==
# == Step 12: M2 order-bound shares (DEC-201..203) ==
add_executable(test_step12 conformance/test_step12.cpp)
target_include_directories(test_step12 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step12_conformance COMMAND test_step12)

# == Step 13: M2 production hardening (DEC-204..206) ==
add_executable(test_step13 conformance/test_step13.cpp)
target_include_directories(test_step13 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step13_conformance COMMAND test_step13)

# == Step 14: fold step family (DEC-207) ==
add_executable(test_step14 conformance/test_step14.cpp)
target_include_directories(test_step14 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step14_conformance COMMAND test_step14)

# == Step 15: CCS constraint layer (DEC-208) ==
add_executable(test_step15 conformance/test_step15.cpp)
target_include_directories(test_step15 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step15_conformance COMMAND test_step15)

# == Step 16: NIVC fold accumulator (DEC-209) ==
add_executable(test_step16 conformance/test_step16.cpp)
target_include_directories(test_step16 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step16_conformance COMMAND test_step16)

# == Step 17: epoch pipeline (DEC-210) ==
add_executable(test_step17 conformance/test_step17.cpp)
target_include_directories(test_step17 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step17_conformance COMMAND test_step17)

# == Step 18: G1 transport skeleton (DEC-211) ==
add_executable(test_step18 conformance/test_step18.cpp)
target_include_directories(test_step18 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step18_conformance COMMAND test_step18)

# == Step 19: sum-check engine (DEC-212) ==
add_executable(test_step19 conformance/test_step19.cpp)
target_include_directories(test_step19 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step19_conformance COMMAND test_step19)

# == Step 20: multilinear PCS (DEC-213) ==
add_executable(test_step20 conformance/test_step20.cpp)
target_include_directories(test_step20 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step20_conformance COMMAND test_step20)

# == Step 21: NIFS fold (DEC-214) ==
add_executable(test_step21 conformance/test_step21.cpp)
target_include_directories(test_step21 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step21_conformance COMMAND test_step21)

# == Step 22: light-client epoch-header certificate (DEC-215) ==
add_executable(test_step22 conformance/test_step22.cpp)
target_include_directories(test_step22 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step22_conformance COMMAND test_step22)

# == Step 23: phi0-phi7 end-to-end epoch (DEC-216) ==
add_executable(test_step23 conformance/test_step23.cpp)
target_include_directories(test_step23 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step23_conformance COMMAND test_step23)

# == Step 24: Vesta field twin (DEC-222) ==
add_executable(test_step24 conformance/test_step24.cpp)
target_include_directories(test_step24 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step24_conformance COMMAND test_step24)

# == Step 25: Vesta Poseidon (DEC-223) ==
add_executable(test_step25 conformance/test_step25.cpp)
target_include_directories(test_step25 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step25_conformance COMMAND test_step25)

# == Step 26: Vesta curve ops (DEC-224) ==
add_executable(test_step26 conformance/test_step26.cpp)
target_include_directories(test_step26 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step26_conformance COMMAND test_step26)

# == Step 27: CycleFold absorption (DEC-225) ==
add_executable(test_step27 conformance/test_step27.cpp)
target_include_directories(test_step27 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step27_conformance COMMAND test_step27)

# == Step 28: Pallas curve ops (DEC-226) ==
add_executable(test_step28 conformance/test_step28.cpp)
target_include_directories(test_step28 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step28_conformance COMMAND test_step28)

# == Step 29: Pedersen Layer 1 (DEC-227) ==
add_executable(test_step29 conformance/test_step29.cpp)
target_include_directories(test_step29 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step29_conformance COMMAND test_step29)

# == Step 30: WHIR-class wrap (DEC-228) ==
add_executable(test_step30 conformance/test_step30.cpp)
target_include_directories(test_step30 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step30_conformance COMMAND test_step30)

# == Step 31: HyperNova multifold core (DEC-229) ==
add_executable(test_step31 conformance/test_step31.cpp)
target_include_directories(test_step31 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step31_conformance COMMAND test_step31)

# == Step 32: Commitment folding (DEC-230) ==
add_executable(test_step32 conformance/test_step32.cpp)
target_include_directories(test_step32 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step32_conformance COMMAND test_step32)

# == Step 33: f_exec circuit (DEC-231) ==
add_executable(test_step33 conformance/test_step33.cpp)
target_include_directories(test_step33 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step33_conformance COMMAND test_step33)

# == Step 34: the epoch chain + pi_E (DEC-232) ==
add_executable(test_step34 conformance/test_step34.cpp)
target_include_directories(test_step34 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step34_conformance COMMAND test_step34)

# ---- P5-E: stake/slash/cluster/adversarial conformance (step35) ----
add_executable(test_step35 conformance/test_step35.cpp)
target_include_directories(test_step35 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step35_conformance COMMAND test_step35)

# ---- P5-H: eclipse containment matrix (step36) ----
add_executable(test_step36 conformance/test_step36.cpp)
target_include_directories(test_step36 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step36_conformance COMMAND test_step36)

# ---- P5-F: activation lookup certification (step37) ----
add_executable(test_step37 conformance/test_step37.cpp)
target_include_directories(test_step37 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step37_conformance COMMAND test_step37)

# ---- P5-F phase-2: LogUp multiset argument (step38) ----
add_executable(test_step38 conformance/test_step38.cpp)
target_include_directories(test_step38 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step38_conformance COMMAND test_step38)

# ---- P5-G: ModelCommit binding (step39) ----
add_executable(test_step39 conformance/test_step39.cpp)
target_include_directories(test_step39 PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
add_test(NAME step39_conformance COMMAND test_step39)

# ---- P5-D+/Gate-3: the shipped binaries (epoch_node + tools) ----
add_executable(epoch_node tools/epoch_node.cpp)
target_include_directories(epoch_node PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")
target_link_libraries(epoch_node PRIVATE pthread)

add_executable(votecast tools/votecast.cpp)
target_include_directories(votecast PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")

add_executable(envfaucet tools/envfaucet.cpp)
target_include_directories(envfaucet PRIVATE "${CMAKE_SOURCE_DIR}/include" "${CMAKE_SOURCE_DIR}/generated")

# ---- Phase 6.5: GPU attachment (DEF-268: AFTER all targets are defined) ----
# CMake target_sources/set_target_properties require the target to exist at
# command time. epoch_node is defined below the check_language block, so the
# attachment must happen here, at end-of-file.
add_executable(test_step40 conformance/test_step40_gpu_cross.cpp)
target_include_directories(test_step40 PRIVATE include generated)
add_executable(test_step41 conformance/test_step41_actlogup.cpp)
target_include_directories(test_step41 PRIVATE include generated)
add_executable(test_step42 conformance/test_step42_e2e_forward.cpp)
target_include_directories(test_step42 PRIVATE include generated)
add_executable(test_step43 conformance/test_step43_scale476.cpp)
target_include_directories(test_step43 PRIVATE include generated)
add_executable(test_step45 conformance/test_step45_peersec.cpp)
target_include_directories(test_step45 PRIVATE include generated)
add_executable(test_step46 conformance/test_step46_ingest.cpp)
target_include_directories(test_step46 PRIVATE include generated)
add_executable(test_step47 conformance/test_step47_result.cpp)
target_include_directories(test_step47 PRIVATE include generated)
add_executable(test_step48 conformance/test_step48_exp.cpp)
target_include_directories(test_step48 PRIVATE include generated)
add_executable(test_step49 conformance/test_step49_rcp.cpp)
target_include_directories(test_step49 PRIVATE include generated)
add_executable(test_step50 conformance/test_step50_verifier_gate.cpp)
target_include_directories(test_step50 PRIVATE include generated)
add_executable(test_step52 conformance/test_step52_verifier_rotate.cpp)
target_include_directories(test_step52 PRIVATE include generated)
add_executable(test_step53 conformance/test_step53_faucet_claim.cpp)
target_include_directories(test_step53 PRIVATE include generated)
add_executable(test_step54 conformance/test_step54_poseidon_r1cs.cpp)
target_include_directories(test_step54 PRIVATE include generated)
# ---- Phase 6.17 v2 s4 (DEC-s4): DKG rotation, real registry, block-shard, attention ----
add_executable(test_step55 conformance/test_step55_dkg_rotate.cpp)
target_include_directories(test_step55 PRIVATE include generated)
add_executable(test_step56 conformance/test_step56_model_registry.cpp)
target_include_directories(test_step56 PRIVATE include generated)
add_executable(test_step57 conformance/test_step57_block_shard.cpp)
target_include_directories(test_step57 PRIVATE include generated)
add_executable(test_step58 conformance/test_step58_attention.cpp)
target_include_directories(test_step58 PRIVATE include generated)
add_executable(test_step59 conformance/test_step59_softmax.cpp)
target_include_directories(test_step59 PRIVATE include generated)
add_executable(test_step60 conformance/test_step60_attention_full.cpp)
target_include_directories(test_step60 PRIVATE include generated)
add_executable(test_step61 conformance/test_step61_layernorm.cpp)
target_include_directories(test_step61 PRIVATE include generated)
add_executable(test_step62 conformance/test_step62_shard_fold.cpp)
target_include_directories(test_step62 PRIVATE include generated)
# ---- P3 (Zero-MEV) production: threshold-224 capstone + high-volume mempool ----
add_executable(test_step63 conformance/test_step63_scale224.cpp)
target_include_directories(test_step63 PRIVATE include generated)
add_test(NAME step63_conformance COMMAND test_step63)
add_executable(test_step64 conformance/test_step64_m2pool.cpp)
target_include_directories(test_step64 PRIVATE include generated)
add_test(NAME step64_conformance COMMAND test_step64)
add_executable(test_step65 conformance/test_step65_p2production.cpp)
target_include_directories(test_step65 PRIVATE include generated)
add_test(NAME step65_conformance COMMAND test_step65)
add_executable(test_step66 conformance/test_step66_properties.cpp)
target_include_directories(test_step66 PRIVATE include generated)
add_test(NAME step66_conformance COMMAND test_step66)
add_executable(test_step67 conformance/test_step67_p4production.cpp)
target_include_directories(test_step67 PRIVATE include generated)
add_test(NAME step67_conformance COMMAND test_step67)
add_executable(test_step68 conformance/test_step68_p5duallayer.cpp)
target_include_directories(test_step68 PRIVATE include generated)
add_test(NAME step68_conformance COMMAND test_step68)
add_executable(test_step69 conformance/test_step69_h5spec.cpp)
target_include_directories(test_step69 PRIVATE include generated)
add_test(NAME step69_conformance COMMAND test_step69)
add_executable(test_step70 conformance/test_step70_uptime.cpp)
target_include_directories(test_step70 PRIVATE include generated)
add_test(NAME step70_conformance COMMAND test_step70)

# ── P7 (DEF-414): the gate RUNS everything it builds ─────────────────────
# CA-R380: 21 conformance programs (steps 40-62) were built but never
# ctest-registered — "built ≠ run" (external review, Nov 2026). Registered
# with honest per-test timeouts: step50/step57/step67 are measured-heavy
# (3-5 min each), the rest 240s. diag5/diag6 stay gate-run (their verdicts
# are grep-asserted directly); epoch_node/votecast/envfaucet/rung_probe/
# shardprobe stay tools, not pass/fail conformance.
add_executable(test_step71 conformance/test_step71_review.cpp)
target_include_directories(test_step71 PRIVATE include generated)
add_test(NAME step71_conformance COMMAND test_step71)
# ── P8: the FOUR-PILLAR INTEGRATION conformance ──────────────────────────
# The external review's five integration questions, pinned as executable
# laws: one process, one epoch, every pillar seam fail-closed (committee
# law, ceremony gates, threshold gate, order lock, content-bound fold,
# pi_E binding, settlement->voice, MSSC finality).
add_executable(test_step72 conformance/test_step72_integration.cpp)
target_include_directories(test_step72 PRIVATE include generated)
add_test(NAME step72_conformance COMMAND test_step72)
set_tests_properties(step72_conformance PROPERTIES TIMEOUT 240)
# ── P9: the EXTERNAL API CONTRACT conformance ────────────────────────────
# The Dec-2026 external PoUW experiment caught two real API defects; this
# program pins the corrected contract FAIL-CLOSED over the REAL serve_request:
# the auth gate, the field swap (DEF-424: tier/commitment named truthfully,
# no "verification" at queue time), the dead clamp (DEF-423: out-of-range n
# is a hard 400 that queues NOTHING), the band gate, the result and
# claim_inputs round trips, and the honest verifier zero state.
add_executable(test_step73 conformance/test_step73_api_contract.cpp)
target_include_directories(test_step73 PRIVATE include generated)
add_test(NAME step73_conformance COMMAND test_step73)
set_tests_properties(step73_conformance PROPERTIES TIMEOUT 120)
# DEF-426: duplicate-work resistance — the canonical content identity, the
# composed settlement law (content settles ONCE across work ids/epochs), the
# 409 submit gate over the REAL serve_request, and the pool audit's
# content_dupes report. The regression for the Dec-2026 duplicate-credit
# audit: identical matrices can no longer farm useful-work weight.
add_executable(test_step74 conformance/test_step74_duplicate_work.cpp)
target_include_directories(test_step74 PRIVATE include generated)
add_test(NAME step74_conformance COMMAND test_step74)
set_tests_properties(step74_conformance PROPERTIES TIMEOUT 120)
# DEF-427 (P1/P2 demand law): registered models + dataset provenance — the
# regression for the Dec-2026 trivial-mutation farming probe (9 single-element
# mutations earned 90% of an epoch's credit): mutations, random GEMM and
# re-provenanced duplicates now settle ZERO with the reason named.
add_executable(test_step75 conformance/test_step75_demand_policy.cpp)
target_include_directories(test_step75 PRIVATE include generated)
add_test(NAME step75_conformance COMMAND test_step75)
set_tests_properties(step75_conformance PROPERTIES TIMEOUT 120)

add_executable(test_step76 conformance/test_step76_chain_shape.cpp)
target_include_directories(test_step76 PRIVATE include generated)
add_test(NAME step76_conformance COMMAND test_step76)
set_tests_properties(step76_conformance PROPERTIES TIMEOUT 120)

# ---- P14: the registry bounds law (DEF-430) + the certified softmax op (DEF-431)
add_executable(test_step77 conformance/test_step77_registry_bounds.cpp)
target_include_directories(test_step77 PRIVATE include generated)
add_test(NAME step77_conformance COMMAND test_step77)
set_tests_properties(step77_conformance PROPERTIES TIMEOUT 120)

add_executable(test_step78 conformance/test_step78_softmax_law.cpp)
target_include_directories(test_step78 PRIVATE include generated)
add_test(NAME step78_conformance COMMAND test_step78)
set_tests_properties(step78_conformance PROPERTIES TIMEOUT 120)

# ---- P15 (DEF-432): the proof-parser transcript-dimension law + the fuzz wall
add_executable(test_step79 conformance/test_step79_proof_parser_fuzz.cpp)
target_include_directories(test_step79 PRIVATE include generated)
add_test(NAME step79_conformance COMMAND test_step79)
set_tests_properties(step79_conformance PROPERTIES TIMEOUT 120)

# ---- P15 (DEF-433): the certified LayerNorm law (the fifth committed op)
add_executable(test_step80 conformance/test_step80_layernorm_law.cpp)
target_include_directories(test_step80 PRIVATE include generated)
add_test(NAME step80_conformance COMMAND test_step80)
set_tests_properties(step80_conformance PROPERTIES TIMEOUT 120)

# ---- P18 (DEF-435/CA-R409): the PER-SAMPLE LayerNorm, its model-bound
# affine form (gamma/beta ride the v2 model commitment) and the AXIS LAW
add_executable(test_step81 conformance/test_step81_layernorm_sample_law.cpp)
target_include_directories(test_step81 PRIVATE include generated)
add_test(NAME step81_conformance COMMAND test_step81)
set_tests_properties(step81_conformance PROPERTIES TIMEOUT 120)

# ---- P19 (DEF-438): the certified transformer ops (tanh-GELU, RMSNorm, RoPE, softmax+I)
add_executable(test_step82 conformance/test_step82_transformer_ops.cpp)
target_include_directories(test_step82 PRIVATE include generated)
add_test(NAME step82_conformance COMMAND test_step82)
set_tests_properties(step82_conformance PROPERTIES TIMEOUT 120)

# ---- P19 (DEF-439/440/441): the durable registry journal, the content decree, the model side
add_executable(test_step83 conformance/test_step83_registry_journal.cpp)
target_include_directories(test_step83 PRIVATE include generated)
add_test(NAME step83_conformance COMMAND test_step83)
add_executable(test_step84 conformance/test_step84_journal_durability.cpp)
target_include_directories(test_step84 PRIVATE include generated)
add_test(NAME step84_conformance COMMAND test_step84)
set_tests_properties(step84_conformance PROPERTIES TIMEOUT 180)
add_executable(test_step85 conformance/test_step85_challenge_law.cpp)
target_include_directories(test_step85 PRIVATE include generated)
add_test(NAME step85_conformance COMMAND test_step85)
set_tests_properties(step85_conformance PROPERTIES TIMEOUT 180)
set_tests_properties(step83_conformance PROPERTIES TIMEOUT 120)
add_executable(test_step86 conformance/test_step86_authenticated_decree.cpp)
target_include_directories(test_step86 PRIVATE include generated)
add_test(NAME step86_conformance COMMAND test_step86)
set_tests_properties(step86_conformance PROPERTIES TIMEOUT 180)
add_executable(test_step87 conformance/test_step87_adversarial_regressions.cpp)
target_include_directories(test_step87 PRIVATE include generated)
add_test(NAME step87_conformance COMMAND test_step87)
set_tests_properties(step87_conformance PROPERTIES TIMEOUT 180)

# ---- P23 (DEF-463/466): the verifier's cost work is bit-identical after the
# row-sum claim fold and the hardware SHA-256 block transform
add_executable(test_step88 conformance/test_step88_verifier_cost_identity.cpp)
target_include_directories(test_step88 PRIVATE include generated)
add_test(NAME step88_conformance COMMAND test_step88)
set_tests_properties(step88_conformance PROPERTIES TIMEOUT 180)

# ---- P23 (DEF-464/465): the large-claim delivery and the raised band
add_executable(test_step89 conformance/test_step89_large_claim_delivery.cpp)
target_include_directories(test_step89 PRIVATE include generated)
add_test(NAME step89_conformance COMMAND test_step89)
set_tests_properties(step89_conformance PROPERTIES TIMEOUT 180)

# ---- P24: audit soundness, parser completeness, secure Freivalds, file-delivery & pool regressions
add_executable(test_step90 conformance/test_step90_p24_audit_fixes.cpp)
target_include_directories(test_step90 PRIVATE include generated)
target_link_libraries(test_step90 PRIVATE pthread)
add_test(NAME step90_conformance COMMAND test_step90)

# P25 (DEF-478..482): the external review's attacks as regression tests
add_executable(test_step91 conformance/test_step91_external_review_attacks.cpp)
target_include_directories(test_step91 PRIVATE include generated)
target_link_libraries(test_step91 PRIVATE pthread)
add_test(NAME step91_conformance COMMAND test_step91)

# P26 (DEF-484/485): the epoch proof's statement binding; the genesis committee's scope
add_executable(test_step92 conformance/test_step92_epoch_binding.cpp)
target_include_directories(test_step92 PRIVATE include generated)
target_link_libraries(test_step92 PRIVATE pthread)
add_test(NAME step92_conformance COMMAND test_step92)
set_tests_properties(step90_conformance PROPERTIES TIMEOUT 180)

# ---- P23 (DEF-463): the verifier cost model at scale (no proving)
add_executable(economics_scale tools/economics_scale.cpp)
target_include_directories(economics_scale PRIVATE include generated)

# ---- P14 (CA-R405): the INDEPENDENT WORKER (the worker/verifier split's
# computing side; the node verifies its proof without the n^3 recompute)
add_executable(claim_worker tools/claim_worker.cpp)
target_include_directories(claim_worker PRIVATE include generated)

# ---- P21 (DEF-448): golden vectors for the independent Python verifier
add_executable(poseidon_vectors tools/poseidon_vectors.cpp)
target_include_directories(poseidon_vectors PRIVATE include generated)

# ---- P21 (DEF-450): signs an authenticated decree for the fleet gates
add_executable(decree_sign tools/decree_sign.cpp)
target_include_directories(decree_sign PRIVATE include generated)

# ---- P21 (DEF-449): the C++ side of the proof mutation campaign
add_executable(mutation_driver tools/mutation_driver.cpp)
target_include_directories(mutation_driver PRIVATE include generated)

# ---- P16: the CONTINUOUS fuzzing harness (clang + libFuzzer only; OFF by
# default so the standard gate never depends on clang). Build:
#   cmake -B build-fuzz -DCMAKE_CXX_COMPILER=clang++ #         -DCMAKE_CXX_FLAGS="-fsanitize=address,fuzzer" -DHSMA_BUILD_FUZZERS=ON
#   cmake --build build-fuzz --target fuzz_proofserde
option(HSMA_BUILD_FUZZERS "Build the libFuzzer harnesses (clang + libFuzzer required)" OFF)
if(HSMA_BUILD_FUZZERS)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "HSMA_BUILD_FUZZERS requires clang++ (libFuzzer)")
    endif()
    add_executable(fuzz_proofserde tools/fuzz_proofserde.cpp)
    target_include_directories(fuzz_proofserde PRIVATE include generated)
    target_compile_options(fuzz_proofserde PRIVATE -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all)
    target_link_options(fuzz_proofserde PRIVATE -fsanitize=fuzzer,address,undefined)
endif()
add_test(NAME step40_conformance COMMAND test_step40)
add_test(NAME step41_conformance COMMAND test_step41)
add_test(NAME step42_conformance COMMAND test_step42)
add_test(NAME step43_conformance COMMAND test_step43)
add_test(NAME step45_conformance COMMAND test_step45)
add_test(NAME step46_conformance COMMAND test_step46)
add_test(NAME step47_conformance COMMAND test_step47)
add_test(NAME step48_conformance COMMAND test_step48)
add_test(NAME step49_conformance COMMAND test_step49)
add_test(NAME step50_conformance COMMAND test_step50)
add_test(NAME step52_conformance COMMAND test_step52)
add_test(NAME step53_conformance COMMAND test_step53)
add_test(NAME step54_conformance COMMAND test_step54)
add_test(NAME step55_conformance COMMAND test_step55)
add_test(NAME step56_conformance COMMAND test_step56)
add_test(NAME step57_conformance COMMAND test_step57)
add_test(NAME step58_conformance COMMAND test_step58)
add_test(NAME step59_conformance COMMAND test_step59)
add_test(NAME step60_conformance COMMAND test_step60)
add_test(NAME step61_conformance COMMAND test_step61)
add_test(NAME step62_conformance COMMAND test_step62)
# CA-R441 (the 2027-01-01 gate): these three are the production-scale tests
# (a 141k-row circuit folded 476 times, the mainnet-scale proofs); they are
# memory-bound and are the slowest tests in the suite. Their 900 s kill switch
# was only 2.7-4.7x their measured CI time (337 / 246 / 190 s), and on a
# contended runner (that run: step50 +30%, step57 +38%, step67 >= 4.7x with the
# same code that runs in 114-118 s alone) it killed a CORRECT tree. The kill
# switch only catches hangs, so it is sized at 8-14x the measured CI time. The
# tests' OWN measured performance laws (the 600 s fold window, the 30 s
# CycleFold bound, the circuit build bound) are unchanged — they are the
# performance gate; the timeout is not. PROCESSORS 2: under `ctest -j 4` at most
# two of them run at once, so the heaviest tests stop contending with each other.
set_tests_properties(step50_conformance step57_conformance step67_conformance
  PROPERTIES TIMEOUT 2700 PROCESSORS 2)
set_tests_properties(step40_conformance step41_conformance step42_conformance
  step43_conformance step45_conformance step46_conformance step47_conformance
  step48_conformance step49_conformance step52_conformance step53_conformance
  step54_conformance step55_conformance step56_conformance step58_conformance
  step59_conformance step60_conformance step61_conformance step62_conformance
  step71_conformance
  PROPERTIES TIMEOUT 240)
add_executable(rung_probe tools/rung_probe.cpp)
target_include_directories(rung_probe PRIVATE include generated)
add_executable(shardprobe tools/shardprobe.cpp)
target_include_directories(shardprobe PRIVATE include generated)
if(CMAKE_CUDA_COMPILER AND EXISTS "${CMAKE_SOURCE_DIR}/gpu/gemm_pallas.cu")
  if(TARGET epoch_node)
    target_sources(epoch_node PRIVATE gpu/gemm_pallas.cu)
    set_target_properties(epoch_node PROPERTIES CUDA_ARCHITECTURES "75;86;89;120" CUDA_STANDARD 17)
  endif()
  if(TARGET test_step40)
    target_sources(test_step40 PRIVATE gpu/gemm_pallas.cu)
    set_target_properties(test_step40 PROPERTIES CUDA_ARCHITECTURES "75;86;89;120" CUDA_STANDARD 17)
  endif()
  message(STATUS "[gpu] kernel attached: epoch_node + test_step40")
endif()

# DEF-473: every executable target must order after hsma_generated so
# `cmake --build build --clean-first --parallel $(nproc)` (which cleans the 7
# GEN_OUTPUTS headers first) never races compilation against gen_run_new.py on
# high-core-count hosts.
get_property(_hsma_targets DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} PROPERTY BUILDSYSTEM_TARGETS)
foreach(_hsma_t IN LISTS _hsma_targets)
  get_target_property(_hsma_type ${_hsma_t} TYPE)
  if(_hsma_type STREQUAL "EXECUTABLE")
    add_dependencies(${_hsma_t} hsma_generated)
  endif()
endforeach()
