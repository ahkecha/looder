#ifndef LOODER_PE_MAP_H
#define LOODER_PE_MAP_H

/*
 * Host-side PE image mapper for the corpus validator.
 *
 * gate_build() interprets every RVA as a direct offset into the buffer it is
 * given.  That is correct for a mapped image (what the Windows loader hands to
 * the runtime), but not for a raw on-disk PE file: in a raw file, section
 * content lives at PointerToRawData, while gate_build expects it at
 * VirtualAddress.
 *
 * pe_map_open() normalises either input form into a fresh, zero-filled buffer
 * of exactly SizeOfImage bytes:
 *
 *   PE_LAYOUT_RAW       raw file: headers + sections copied to their RVAs
 *   PE_LAYOUT_IMAGE     already a mapped image: first SizeOfImage bytes used
 *   PE_LAYOUT_IDENTITY  raw file whose raw offsets equal its RVAs; the two
 *                       layouts coincide, so the bytes are used as-is
 *
 * The mapper validates every header, section and range before reading or
 * writing, uses 64-bit arithmetic for all bounds checks, and rejects
 * overlapping virtual sections.  It never trusts SizeOfImage beyond
 * PE_MAP_MAX_IMAGE.
 *
 * This file is host-only tooling.  The production loader's mapped-image path
 * is unchanged; pe_map.c is not linked into looder.exe.
 */

#include "types.h"
#include "winstructs.h"

#define PE_MAP_MAX_IMAGE      (256u * 1024u * 1024u)
#define PE_MAP_MAX_FILE       (512u * 1024u * 1024u)
#define PE_MAP_MAX_SECTIONS   96u

/* gate_build() requires at least 8 modelled entries.  Layout detection uses
 * the same floor: a candidate interpretation must yield at least this many
 * Nt* stubs before it is considered plausible. */
#define PE_MAP_MIN_NT_STUBS   8u

typedef enum {
    PE_MAP_OK = 0,
    PE_MAP_ERR_ARG,
    PE_MAP_ERR_FILE_TOO_SMALL,
    PE_MAP_ERR_FILE_TOO_LARGE,
    PE_MAP_ERR_DOS_MAGIC,
    PE_MAP_ERR_LFANEW,
    PE_MAP_ERR_NT_TRUNCATED,
    PE_MAP_ERR_NT_MAGIC,
    PE_MAP_ERR_OPT_MAGIC,
    PE_MAP_ERR_OPT_SIZE,
    PE_MAP_ERR_SIZE_IMAGE,
    PE_MAP_ERR_SIZE_HEADERS,
    PE_MAP_ERR_SECTIONS,
    PE_MAP_ERR_SECTION_TABLE,
    PE_MAP_ERR_SECTION_RANGE,
    PE_MAP_ERR_SECTION_OVERLAP,
    PE_MAP_ERR_NO_EXPORT,
    PE_MAP_ERR_EXPORT,
    PE_MAP_ERR_EXPORT_SCORE,
    PE_MAP_ERR_LAYOUT_AMBIGUOUS,
    PE_MAP_ERR_ALLOC
} PE_MAP_STATUS;

typedef enum {
    PE_LAYOUT_NONE = 0,
    PE_LAYOUT_RAW = 1,
    PE_LAYOUT_IMAGE = 2,
    PE_LAYOUT_IDENTITY = 3
} PE_LAYOUT;

typedef struct {
    u8        *image;       /* owned buffer of exactly image_size bytes */
    u32        image_size;  /* SizeOfImage from the PE optional header */
    PE_LAYOUT  layout;      /* how the buffer was produced */
    u32        sections;    /* NumberOfSections */
    u32        nt_stubs;    /* Nt* stubs seen by the post-map sanity probe */
} PE_MAP;

/*
 * Normalise file_data[0..file_size) into an image-layout buffer.
 *
 * On success returns PE_MAP_OK and fills *out (caller must pe_map_close()).
 * On failure returns a non-OK status and leaves *out zeroed.
 */
PE_MAP_STATUS pe_map_open(const u8 *file_data, u32 file_size, PE_MAP *out);

/* Free the image buffer and zero the structure.  Safe on NULL / zeroed. */
void pe_map_close(PE_MAP *m);

const char *pe_map_status_str(PE_MAP_STATUS s);
const char *pe_layout_str(PE_LAYOUT l);

#endif /* LOODER_PE_MAP_H */
