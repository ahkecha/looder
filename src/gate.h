#ifndef LOODER_GATE_H
#define LOODER_GATE_H

#include "types.h"
#include "winstructs.h"

/*
 * AnchorGate — syscall-number reconstruction from export-table geometry.
 *
 * Hell's Gate reads the `mov eax, imm32` of each stub.  Halo's Gate reads the
 * same bytes from a neighbour when a stub is hooked.  FreshyCalls sorts the
 * export table by RVA and treats the sort index as the SSN.  All three need
 * the stub bytes (or assume there are no gaps in the syscall table).
 *
 * AnchorGate does neither.  On Windows, ntdll lays out Nt* stubs in ascending
 * syscall-number order, padded to a fixed stride.  An exported function that
 * is missing from the table leaves a stride-sized hole.  So:
 *
 *     SSN(entry) = base + gaps_before(entry) + index(entry)
 *
 * where gaps_before is recovered from the RVA deltas alone and `base` comes
 * from one clean stub if there is one, or from a single live probe if every
 * stub is hooked.  No stub byte is read to derive a number, so an inline hook,
 * a trampoline or a forged `mov eax` cannot move the answer.  Clean stubs are
 * still read, but only to vote on `base` and to raise confidence.
 *
 * Every entry carries a confidence score; the loader refuses to run when a
 * number it needs is below GATE_CONF_MIN.
 */

#define GATE_MAX        800
#define GATE_CONF_MIN   50
#define GATE_BASE_UNKNOWN 0xFFFFFFFFu
#define GATE_STUB_SCAN  64   /* max bytes between stub start and syscall; ret */

typedef struct {
    DWORD name_hash;
    const char *name;   /* into the mapped image; diagnostics only */
    u32   rva;
    u32   ssn;
    u32   own_ssn;
    u16   gap_before;
    u8    syscall_off;
    u8    own;      /* stub parses cleanly and yields an imm32 */
    u8    conf;
} GATE_ENTRY;

typedef struct {
    GATE_ENTRY e[GATE_MAX];
    ptr        mod;
    u32        count;
    u32        stride;
    u32        base;
    u8         have_base;
    u32        anchors;
} GATE;

/*
 * Enumerate the Nt* exports of a mapped image into a RVA-ordered table and
 * resolve what can be resolved.  Returns the number of entries, or 0 when the
 * image does not look like ntdll (no exports, no stubs).
 *
 * Pure memory reads: safe to run from a host test against a synthetic image.
 */
int gate_build(ptr mod, GATE *g);

/* Index of a name hash, or -1. */
int gate_find(const GATE *g, DWORD name_hash);

/*
 * Pin the table to a known SSN for entry idx (usually from a probe) and
 * recompute every derived value.  Returns 0 if idx is out of range.
 */
int gate_calibrate(GATE *g, int idx, u32 true_ssn);

/*
 * Recompute SSNs and confidence from the current base.  Called by
 * gate_calibrate(); exposed for tests.
 */
void gate_fill(GATE *g);

/* Address of the `syscall; ret` inside entry idx, or 0. */
ptr gate_syscall_at(const GATE *g, int idx);

#endif /* LOODER_GATE_H */
