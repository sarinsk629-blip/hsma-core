// ═══════════════════════════════════════════════════════════════════════════
// HSMA :: alloc.hpp — DEF-475: keep the process heap (the page-fault churn).
//
// THE FINDING (2027-01-01, the gate that failed twice on a correct tree): the
// epoch fold — and the production-scale conformance tests that run it —
// allocate and free several multi-megabyte vectors on EVERY fold (the
// instance's assignment and error vectors, the cross terms, the folded
// accumulator). glibc hands each of them back to the operating system when it
// is freed (blocks above its mmap threshold are unmapped, and the top of the
// heap is trimmed), so the next fold has to fault all of that memory in again.
//
//   MEASURED: one 476-fold epoch takes 4,813,426 minor page faults — about
//   40 MB of fresh pages per fold. With the heap kept: 557 faults, and the
//   same fold in 64.1 s instead of 73.3 s on the same host (every result
//   bit-identical: only the allocator is tuned).
//
// WHY IT MATTERED: the cost of a page fault is a property of the HOST (memory
// pressure, fragmented memory, huge-page compaction), not of the algorithm.
// The same gate binary measured 154 ms per fold on one CI host and 2,378 ms on
// another; the fold's time had become a measurement of the host. A test with a
// window assertion on that fold is a coin flip on such a host class.
//
// WHAT THIS DOES: asks glibc to keep freed memory in the heap and to serve
// recurring multi-megabyte vectors from it. One-off huge allocations (a claim's
// matrices at the raised band are hundreds of MB) still get their own mapping,
// so a node's steady-state footprint does not grow past its own peak working
// set. No computed value changes; this is not a protocol change. On a
// non-glibc libc this is a no-op.
// ═══════════════════════════════════════════════════════════════════════════
#pragma once
#if defined(__GLIBC__)
#include <malloc.h>
#endif

namespace hsma::alloc {

inline void keep_heap() noexcept {
#if defined(__GLIBC__)
    // Never trim the heap in normal operation (the trim threshold is how much
    // free space may sit at the top of the heap before glibc returns it).
    mallopt(M_TRIM_THRESHOLD, 256 << 20);
    // Grow the heap in large steps instead of a few pages at a time.
    mallopt(M_TOP_PAD, 16 << 20);
    // Recurring vectors up to 64 MiB come from the heap (reused, no faults);
    // anything larger keeps its own mapping and is returned on free.
    mallopt(M_MMAP_THRESHOLD, 64 << 20);
#endif
}

} // namespace hsma::alloc
