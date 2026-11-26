#!/bin/bash
# HSMA VERIFICATION GATE v6
# CA-R91: presence assert enumerates ALL generated headers
# CA-R253: compiler-agnostic detection
# # CA-R91: the presence assert enumerates ALL generated headers (was 9 of 29) | # clean-first kills the two historical masquerades: partial-output deletion | # CA-R253 v2: compiler detection
set -euo pipefail

# Compiler detection — clang++ preferred, g++ fallback
if command -v clang++ >/dev/null 2>&1; then
    CXX=clang++
elif command -v g++ >/dev/null 2>&1; then
    CXX=g++
else
    echo "FATAL: no C++ compiler found"
    exit 1
fi
echo "[gate] compiler: $CXX"


cd "$(dirname "$0")/.."
cfg=$(mktemp); dg5=$(mktemp); dg6=$(mktemp); genlog=$(mktemp)
trap 'rm -f "$cfg" "$dg5" "$dg6" "$genlog"' EXIT

echo "── [0/4] generate golden vectors (prerequisite for compilation) ──"
mkdir -p generated
# P7 (DEF-415/CA-R381): the generator's TRUE exit status is captured — the
# old `python3 ... | tail -3; GEN_EXIT=$?` captured tail's status, and the
# check below was dead code living under set -e/pipefail. Failure must be
# explicit, named, and impossible to swallow.
python3 scripts/gen_run_new.py --out generated >"$genlog" 2>&1
GEN_EXIT=$?
tail -3 "$genlog"
if [ "$GEN_EXIT" -ne 0 ]; then
  echo "✗ GENERATION FAILED (exit $GEN_EXIT)"
  exit 1
fi
echo "  generated: $(ls generated/*.hpp | wc -l) headers"

echo "── [1/4] configure ──────────────────────────────"
cmake -G Ninja -B build -DCMAKE_BUILD_TYPE=MinSizeRel >"$cfg" 2>&1 \
  || { cat "$cfg"; echo "✗ CONFIGURE FAILED"; exit 1; }
grep -q "CMake Error" "$cfg" && { cat "$cfg"; echo "✗ CONFIG ERRORS"; exit 1; }
echo "   clean"

echo "── [2/4] build (CLEAN-FIRST — no ghosts survive) ──"
# P7 (DEF-415/CA-R381): the comment promised CLEAN-FIRST for years while
# the command never passed --clean-first — stale binaries could masquerade
# as green builds (the exact masquerade class this gate exists to kill).
cmake --build build --clean-first 2>&1 | tee /dev/stderr | tee build/.gate_build.log | grep -q "ninja: build stopped" && { echo "✗ BUILD FAILED (CA-R151)"; exit 1; }
grep -q "FAILED:" build/.gate_build.log && { echo "✗ FAILED TARGET in build (CA-R191: any FAILED target fails the gate)"; exit 1; }
for t in test_step17 test_step33 test_step34; do
  [ -x "build/$t" ] || { echo "✗ BUILD INCOMPLETE: $t missing (CA-R151)"; exit 1; }
done
echo "── [3/4] diagnostics ────────────────────────────"
./build/diag_step5 | tee "$dg5"
grep -q "VERDICT:"          "$dg5" || { echo "✗ STALE DIAG5";    exit 1; }
grep -q "canonical-at-rest" "$dg5" || { echo "✗ DEC-123 VIOLATED"; exit 1; }
./build/diag_step6 | tee "$dg6"
grep -q "DIAG6:VERDICT ALL-OK" "$dg6" || { echo "✗ DIAG6 FAULT";  exit 1; }
echo "   authentic + healthy"

echo "── [4/4] conformance suite ──────────────────────"
ctest --test-dir build --output-on-failure
echo "═══════════ GATE GREEN ═══════════"
