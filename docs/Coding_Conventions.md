# Coding conventions

## File size and formatting

- Limit new hand-written source files, headers and tests to 400 lines, including comments
  and blank lines. Split by responsibility. Generated files and third-party code are exempt.
- For existing files over 400 lines, keep fixes local. Put new responsibilities in separate files.
  Avoid unrelated refactoring to meet the limit.
- Use C++20 for host code and the configured CUDA standard for GPU code.
- Follow [.clang-format](../.clang-format) for C++. Use four spaces per indentation level,
  spaces instead of tabs, a 100-column limit and left-aligned pointers such as `const T* data`.
- Follow the local naming and layout conventions in other languages. Format only changed code.
- Keep functions focused on one operation. Introduce a shared helper when it removes repeated
  logic or gives a protocol rule a single implementation.

## Documentation and comments

Use ASCII characters in new documentation, comments and user-facing examples. Use straight
quotes and ordinary hyphens. Preserve exact data in test vectors and external references.

Write in plain, professional English. State the subject and the result directly. Define unfamiliar
terms on first use. Avoid rhetorical questions, scripted introductions, slogans, stock AI phrasing
and sentences that set up an artificial contrast. Give the conditions and limits of measured claims.

Comment only when a reader needs context that the code cannot convey clearly. Use brief Doxygen
comments for new explanations. Cover a constraint, an unusual decision or a consequence for the
caller. Add parameter and return tags only when they clarify the contract.

```cpp
/// @brief Return the encoded length in bytes, including the length prefix.
```

Keep detailed design reasoning in [the decision ledger](DECISIONS.md). Update the relevant
documentation when a public interface or its behaviour changes.

## Protocol changes

Preserve the compile-time checks in `include/hsma/params.hpp` and the integer arithmetic rules
in DEC-090. Link changes to cryptography, consensus, economics or protocol semantics to an entry
in [DECISIONS.md](DECISIONS.md). Record any new decision there.

## Tests

- For a bug fix, add a regression case that reproduces the failure. For new behaviour, cover the
  usual case and the boundary or failure most likely to matter. Extend an existing test where
  practical. Avoid duplicate cases and tests tied to implementation details.
- During development, build and run the affected target. For example, after configuring CMake,
  use `cmake --build build --target test_step4` followed by
  `ctest --test-dir build -R '^step4_conformance$' --output-on-failure` in a POSIX shell.
- For documentation edits, check links, examples and ASCII. For interactive pages, test playback
  and layout at narrow and wide widths.
- Before PR review, run `./scripts/gate.sh` and confirm `GATE GREEN` as required by
  [CONTRIBUTING.md](../CONTRIBUTING.md).
