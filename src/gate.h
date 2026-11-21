#ifndef LOODER_GATE_H
#define LOODER_GATE_H

#include "types.h"
#include "winstructs.h"

/*
 * AnchorGate — syscall-number reconstruction from export-table geometry.
 *
 * The fundamental formula:
 *
 *     SSN(i) = base + i + sum(gap_before[0..i])
 *
 * where `i` is the entry's rank in the RVA-sorted export table and
 * `gap_before[i]` counts how many syscall slots are missing between entry
 * i-1 and entry i (inferred from the RVA distance divided by the stride).
 * gap_before[0] is always 0.
 *
 * The three logically separate phases:
 *
 * 1. Geometry reconstruction (gate_build):
 *    Enumerate Nt* exports, sort by RVA, compute stride (GCD of adjacent
 *    deltas), and derive gap_before values.  This is entirely passive; no
 *    stubs are executed.
 *
 * 2. Absolute calibration (gate_vote_base / gate_calibrate):
 *    Each clean stub contributes a candidate base:
 *      candidate = own_ssn - i - sum(gap_before[0..i])
 *    A majority vote over all clean anchors establishes the absolute base.
 *    When all stubs are hooked, gate_calibrate() pins the base from a live
 *    probe result.  Contradictory evidence (split vote) leaves have_base=0
 *    and all entries get conf=0.
 *
 * 3. Validation (GateVerify in looder.c):
 *    Each entry used by the loader is independently validated by executing
 *    the reconstructed SSN and checking the kernel's response.  An
 *    ambiguous probe result is documented and treated as corroboration only.
 *
 * Threat model:
 * - Prefix hooks (overwriting the first 5 bytes of a stub): tolerated.
 *   Geometry and the `syscall; ret` body are unchanged.
 * - Forged `mov eax, imm32`: tolerated via majority vote.
 * - Export-table manipulation (re-ordering, adding fake Nt entries): gate_build
 *   would accept them; they add noise to the gap accounting but cannot move
 *   the base if the honest anchors outvote any forged ones.
 * - Module replacement (swapping ntdll entirely): not addressed; that
 *   requires OS-level trust.
 * - All stubs hooked: handled by calibration from a live probe.
 * - Irregular stride layout: rejected if too many deltas are non-multiples.
 * - Ambiguous calibration: explicitly refused.
 *
 * NOT a defence against:
 * - Export-table RVA reordering that changes the geometric order.
 * - Live probes for wrong syscalls returning the expected status code
 *   (probe ambiguity; documented per-probe in looder.c).
 * - Windows builds where the first Nt export is not SSN 0 and no clean
 *   stub exists (the probe search is bounded; it fails closed if the
 *   correct SSN is not found within GATE_PROBE_RANGE of the geometric
 *   estimate).
 */

#define GATE_MAX         800
#define GATE_BASE_HIST  1024   /* histogram size for vote; covers SSN 0..1023 */
#define GATE_BASE_UNKNOWN 0xFFFFFFFFu
#define GATE_STUB_SCAN    64   /* max bytes from stub start to syscall;ret */
#define GATE_PROBE_RANGE  32   /* ±range for the all-hooked probe search */

/*
 * Confidence codes.  These are the only values gate_fill() assigns to e->conf.
 * Any entry with conf < GATE_CONF_MIN must not be used.
 *
 *   GATE_CONF_PROVEN    — own anchor; own_ssn agrees with the consensus model.
 *                         The SSN was derived from the stub and confirmed by
 *                         the majority vote.
 *   GATE_CONF_BRACKETED — no own anchor; bracketed by two PROVEN anchors whose
 *                         predictions agree with each other and with the model.
 *   GATE_CONF_ONE_SIDE  — adjacent to exactly one PROVEN anchor; model is
 *                         consistent with that anchor.
 *   GATE_CONF_BASE_ONLY — model only; no nearby proven anchor.  Usable if
 *                         the base is well-established by many clean anchors,
 *                         but weaker evidence than ONE_SIDE.
 *   0                   — no base established, or anchor disagrees with model.
 *                         SSN is set to GATE_BASE_UNKNOWN; never usable.
 */
#define GATE_CONF_PROVEN     100
#define GATE_CONF_BRACKETED   95
#define GATE_CONF_ONE_SIDE    85
#define GATE_CONF_BASE_ONLY   70
#define GATE_CONF_MIN         50   /* minimum acceptable confidence for use */

typedef struct {
    DWORD       name_hash;
    const char *name;        /* pointer into the mapped image; diagnostics only */
    u32         rva;
    u32         ssn;         /* model-derived (after gate_fill); GATE_BASE_UNKNOWN if no base */
    u32         own_ssn;     /* from stub immediate; only meaningful when own=1 */
    u16         gap_before;  /* missing syscall slots before this entry */
    u8          syscall_off; /* byte offset of `syscall` from stub start */
    u8          own;         /* 1 = stub parses cleanly; own_ssn is from the imm32 */
    u8          conf;        /* see GATE_CONF_* above */
} GATE_ENTRY;

typedef struct {
    GATE_ENTRY e[GATE_MAX];
    ptr        mod;
    u32        count;
    u32        stride;
    u32        base;
    u8         have_base;    /* 0 = no base established; all conf values are 0 */
    u32        anchors;      /* number of entries with own=1 */
} GATE;

/*
 * Enumerate the Nt* exports of a mapped image into a RVA-ordered table and
 * establish the base from clean anchors.  Returns the number of entries, or
 * 0 when the image cannot be modelled (too few entries, irregular stride,
 * or contradictory anchor evidence).
 *
 * Contradictory evidence (split majority vote) leaves have_base=0; all
 * entries get conf=0 and must not be used.
 *
 * Pure memory reads: safe to run from a host test against a synthetic image.
 */
int gate_build(ptr mod, GATE *g);

/* Index of a name hash, or -1. */
int gate_find(const GATE *g, DWORD name_hash);

/*
 * Pin the table to a known SSN for entry idx (from a live probe) and
 * recompute every derived value.  Returns 0 if idx is out of range or the
 * arithmetic would underflow.
 *
 * The correct base is:
 *   base = true_ssn - idx - sum(gap_before[0..idx])
 *
 * This includes gap_before[idx] in the sum.
 */
int gate_calibrate(GATE *g, int idx, u32 true_ssn);

/*
 * Recompute SSNs and confidence values from the current base.  Called by
 * gate_build() and gate_calibrate(); exposed for tests.
 */
void gate_fill(GATE *g);

/* Address of the `syscall; ret` inside entry idx, or 0. */
ptr gate_syscall_at(const GATE *g, int idx);

#endif /* LOODER_GATE_H */
