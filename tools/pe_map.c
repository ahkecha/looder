#include "pe_map.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Bytes scanned from a stub start for `0f 05 c3`.  Matches GATE_STUB_SCAN;
 * kept local so this tool does not depend on gate.h. */
#define PE_MAP_SCAN 64u

typedef struct {
    const u8           *file;
    u32                 file_size;
    const MY_NT_HEADERS *nt;
    const MY_SECTION_HEADER *sec;
    u32                 nsec;
    u32                 size_image;
    u32                 size_headers;
    u32                 export_rva;
    u32                 export_size;
} PE_VIEW;

static u32 section_span(const MY_SECTION_HEADER *s)
{
    return s->VirtualSize > s->SizeOfRawData
         ? s->VirtualSize : s->SizeOfRawData;
}

/* Unaligned-safe little-endian reads.  Export tables can point anywhere in
 * the image; a malformed file must not trigger unaligned struct access. */
static u32 rd32(const u8 *p)
{
    u32 v;
    memcpy(&v, p, 4);
    return v;
}

static u16 rd16(const u8 *p)
{
    u16 v;
    memcpy(&v, p, 2);
    return v;
}

/* ------------------------------------------------------------------ */
/* Header validation                                                   */
/* ------------------------------------------------------------------ */

static PE_MAP_STATUS parse_view(const u8 *file, u32 file_size, PE_VIEW *v)
{
    const MY_DOS_HEADER *dos;
    const MY_FILE_HEADER *fh;
    const MY_OPTIONAL_HEADER *opt;
    u64 nt_off, opt_off, opt_end, sec_end;
    u32 opt_size;

    if (!file || !v) return PE_MAP_ERR_ARG;
    if (file_size < sizeof(MY_DOS_HEADER)) return PE_MAP_ERR_FILE_TOO_SMALL;

    dos = (const MY_DOS_HEADER *)file;
    if (dos->e_magic != MY_DOS_SIGNATURE) return PE_MAP_ERR_DOS_MAGIC;
    if (dos->e_lfanew < (i32)sizeof(MY_DOS_HEADER)) return PE_MAP_ERR_LFANEW;
    if (dos->e_lfanew > 0x10000) return PE_MAP_ERR_LFANEW;
    /* The optional header contains 64-bit fields; keep it naturally aligned
     * so malformed headers cannot cause unaligned struct access. */
    if (dos->e_lfanew & 7) return PE_MAP_ERR_LFANEW;

    nt_off = (u32)dos->e_lfanew;
    if (nt_off + 4 + sizeof(MY_FILE_HEADER) > file_size)
        return PE_MAP_ERR_NT_TRUNCATED;
    if (*(const DWORD *)(file + nt_off) != MY_NT_SIGNATURE)
        return PE_MAP_ERR_NT_MAGIC;

    fh      = (const MY_FILE_HEADER *)(file + nt_off + 4);
    opt_off = nt_off + 4 + sizeof(MY_FILE_HEADER);
    opt_size = fh->SizeOfOptionalHeader;

    /*
     * The optional header must at least cover NumberOfRvaAndSizes and the
     * first data-directory entry.  Checking the declared SizeOfOptionalHeader
     * (rather than sizeof(MY_OPTIONAL_HEADER)) keeps every subsequent read
     * inside the bytes the file actually claims to have.
     */
    if (opt_size < offsetof(MY_OPTIONAL_HEADER, DataDirectory)
                   + (MY_DIRECTORY_ENTRY_EXPORT + 1) * sizeof(MY_DATA_DIRECTORY))
        return PE_MAP_ERR_OPT_SIZE;
    if (opt_size & 7) return PE_MAP_ERR_OPT_SIZE;
    opt_end = opt_off + opt_size;
    if (opt_end > file_size) return PE_MAP_ERR_OPT_SIZE;

    opt = (const MY_OPTIONAL_HEADER *)(file + opt_off);
    if (opt->Magic != 0x20B) return PE_MAP_ERR_OPT_MAGIC;  /* PE32+ only */
    if (opt->NumberOfRvaAndSizes <= MY_DIRECTORY_ENTRY_EXPORT)
        return PE_MAP_ERR_OPT_SIZE;

    v->size_image = opt->SizeOfImage;
    if (!v->size_image || v->size_image > PE_MAP_MAX_IMAGE)
        return PE_MAP_ERR_SIZE_IMAGE;

    v->size_headers = opt->SizeOfHeaders;
    if (!v->size_headers || v->size_headers > v->size_image)
        return PE_MAP_ERR_SIZE_HEADERS;
    if (v->size_headers > file_size)
        return PE_MAP_ERR_SIZE_HEADERS;

    v->nsec = fh->NumberOfSections;
    if (!v->nsec || v->nsec > PE_MAP_MAX_SECTIONS)
        return PE_MAP_ERR_SECTIONS;

    sec_end = opt_end + (u64)v->nsec * sizeof(MY_SECTION_HEADER);
    if (sec_end > file_size) return PE_MAP_ERR_SECTION_TABLE;
    if (sec_end > v->size_headers) return PE_MAP_ERR_SECTION_TABLE;
    v->sec = (const MY_SECTION_HEADER *)(file + opt_end);

    v->export_rva  = opt->DataDirectory[MY_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    v->export_size = opt->DataDirectory[MY_DIRECTORY_ENTRY_EXPORT].Size;
    if (!v->export_rva) return PE_MAP_ERR_NO_EXPORT;
    if (v->export_size < sizeof(MY_EXPORT_DIRECTORY)) return PE_MAP_ERR_EXPORT;
    if ((u64)v->export_rva + v->export_size > v->size_image)
        return PE_MAP_ERR_EXPORT;

    v->file      = file;
    v->file_size = file_size;
    v->nt        = (const MY_NT_HEADERS *)(file + nt_off);
    return PE_MAP_OK;
}

/* ------------------------------------------------------------------ */
/* Section validation                                                  */
/* ------------------------------------------------------------------ */

static PE_MAP_STATUS validate_sections(const PE_VIEW *v, int *raw_ok_out)
{
    u32 i, j;
    int raw_ok = 1;

    for (i = 0; i < v->nsec; i++) {
        const MY_SECTION_HEADER *s = &v->sec[i];
        u64 va   = s->VirtualAddress;
        u64 span = section_span(s);
        u64 ro   = s->PointerToRawData;
        u64 rs   = s->SizeOfRawData;

        if (!span) continue;

        /* A section that overlaps the header region is malformed: the mapper
         * copies headers first, then sections, so the result would depend on
         * copy order.  Reject deterministically. */
        if (va < v->size_headers) return PE_MAP_ERR_SECTION_OVERLAP;
        if (va + span > v->size_image) return PE_MAP_ERR_SECTION_RANGE;

        if (rs && ro + rs > v->file_size) raw_ok = 0;
    }

    /* Reject overlapping virtual ranges.  O(n^2) with n <= 96. */
    for (i = 0; i < v->nsec; i++) {
        u64 va_i   = v->sec[i].VirtualAddress;
        u64 span_i = section_span(&v->sec[i]);
        if (!span_i) continue;
        for (j = i + 1; j < v->nsec; j++) {
            u64 va_j   = v->sec[j].VirtualAddress;
            u64 span_j = section_span(&v->sec[j]);
            if (!span_j) continue;
            if (va_i < va_j + span_j && va_j < va_i + span_i)
                return PE_MAP_ERR_SECTION_OVERLAP;
        }
    }

    *raw_ok_out = raw_ok;
    return PE_MAP_OK;
}

/* ------------------------------------------------------------------ */
/* RVA translation and layout probing                                  */
/* ------------------------------------------------------------------ */

/*
 * Translate an RVA to an offset in the input buffer.
 * as_image != 0: the buffer is an image, so offset == RVA.
 * as_image == 0: the buffer is a raw file, so walk the section table.
 * Returns 0 if [rva, rva+size) is not fully backed by bytes.
 */
static int translate_rva(const PE_VIEW *v, u32 rva, u32 size,
                         int as_image, u32 *off_out)
{
    u32 i;

    if (as_image) {
        if (rva >= v->file_size) return 0;
        if (size > v->file_size - rva) return 0;
        *off_out = rva;
        return 1;
    }

    for (i = 0; i < v->nsec; i++) {
        const MY_SECTION_HEADER *s = &v->sec[i];
        u64 span = section_span(s);
        u32 delta;

        if ((u64)rva < s->VirtualAddress) continue;
        if ((u64)rva >= (u64)s->VirtualAddress + span) continue;

        delta = rva - s->VirtualAddress;
        /* The virtual-only tail (VirtualSize > SizeOfRawData) has no file
         * bytes; a read there cannot be satisfied from the raw file. */
        if (delta >= s->SizeOfRawData) return 0;
        if (size > s->SizeOfRawData - delta) return 0;
        if (s->PointerToRawData > v->file_size) return 0;
        if (delta > v->file_size - s->PointerToRawData) return 0;
        if (size > v->file_size - s->PointerToRawData - delta) return 0;

        *off_out = s->PointerToRawData + delta;
        return 1;
    }
    return 0;
}

/*
 * Count Nt* exports whose stub contains `0f 05 c3` under one interpretation
 * of the buffer.  Used only to choose between RAW and IMAGE when both are
 * arithmetically plausible; it is not part of gate_build().
 */
static u32 probe_export_score(const PE_VIEW *v, int as_image)
{
    const u8 *f = v->file;
    u32 ed_off, fa_off, fn_off, fo_off;
    u32 nfunc, nnames, af, an, ao, i, score = 0;

    if (!translate_rva(v, v->export_rva, sizeof(MY_EXPORT_DIRECTORY),
                       as_image, &ed_off))
        return 0;

    nfunc = rd32(f + ed_off + 20);
    nnames = rd32(f + ed_off + 24);
    af = rd32(f + ed_off + 28);
    an = rd32(f + ed_off + 32);
    ao = rd32(f + ed_off + 36);
    if (!nfunc || !nnames || nfunc > 65536u || nnames > 65536u) return 0;

    if (!translate_rva(v, af, nfunc * 4u, as_image, &fa_off))
        return 0;
    if (!translate_rva(v, an, nnames * 4u, as_image, &fn_off))
        return 0;
    if (!translate_rva(v, ao, nnames * 2u, as_image, &fo_off))
        return 0;

    for (i = 0; i < nnames; i++) {
        u32 name_rva = rd32(f + fn_off + i * 4);
        u16 ord      = rd16(f + fo_off + i * 2);
        u32 rva, off, k;
        int found = 0;

        if (ord >= nfunc) continue;
        rva = rd32(f + fa_off + (u32)ord * 4);
        if (!rva || rva >= v->size_image) continue;

        /* Forwarded exports point into the export directory: no stub. */
        if (rva >= v->export_rva && rva < v->export_rva + v->export_size)
            continue;

        if (!translate_rva(v, name_rva, 2, as_image, &off)) continue;
        if (f[off] != 'N' || f[off + 1] != 't') continue;

        if (!translate_rva(v, rva, 3, as_image, &off)) continue;
        for (k = 0; k + 2 < PE_MAP_SCAN; k++) {
            if ((u64)off + k + 2 >= v->file_size) break;
            if (f[off + k] == 0x0F && f[off + k + 1] == 0x05
                && f[off + k + 2] == 0xC3) {
                found = 1;
                break;
            }
        }
        if (found) score++;
    }
    return score;
}

/*
 * Compare every byte gate_build() reads under two candidate image layouts:
 * headers, export directory, the three export arrays, every export name, and
 * each export's stub scan window.
 *
 * Returns 1 when the layouts are equivalent for the model.  This is the
 * correct tie-breaker when both RAW and IMAGE interpretations find the same
 * number of Nt* stubs: the choice is then immaterial to gate_build(), even
 * if unrelated sections differ.
 */
static int export_content_equal(const PE_VIEW *v, const u8 *a, const u8 *b)
{
    u32 nfunc, nnames, fa, fn, fo, i;
    u32 size = v->size_image;

    if (memcmp(a, b, v->size_headers) != 0) return 0;
    if (memcmp(a + v->export_rva, b + v->export_rva, v->export_size) != 0)
        return 0;

    nfunc = rd32(a + v->export_rva + 20);
    nnames = rd32(a + v->export_rva + 24);
    fa = rd32(a + v->export_rva + 28);
    fn = rd32(a + v->export_rva + 32);
    fo = rd32(a + v->export_rva + 36);

    if (fa >= size || nfunc > (size - fa) / 4u) return 0;
    if (fn >= size || nnames > (size - fn) / 4u) return 0;
    if (fo >= size || nnames > (size - fo) / 2u) return 0;
    if (memcmp(a + fa, b + fa, nfunc * 4u) != 0) return 0;
    if (memcmp(a + fn, b + fn, nnames * 4u) != 0) return 0;
    if (memcmp(a + fo, b + fo, nnames * 2u) != 0) return 0;

    for (i = 0; i < nnames; i++) {
        u32 name_rva = rd32(a + fn + i * 4);
        u16 ord      = rd16(a + fo + i * 2);
        u32 rva, len;
        const u8 *na, *nb;
        int is_nt;

        if (name_rva >= size || size - name_rva < 2) return 0;
        na = a + name_rva;
        nb = b + name_rva;
        is_nt = (na[0] == 'N' && na[1] == 't');
        for (;;) {
            if (name_rva >= size) return 0;
            if (*na != *nb) return 0;
            if (!*na) break;
            name_rva++;
            na++;
            nb++;
        }

        /* gate_build() only scans stubs for Nt* names. */
        if (!is_nt) continue;
        if (ord >= nfunc) continue;
        rva = rd32(a + fa + (u32)ord * 4);
        if (!rva || rva >= size) continue;
        /* Forwarded exports have no stub. */
        if (rva >= v->export_rva && rva < v->export_rva + v->export_size)
            continue;
        len = size - rva;
        if (len > PE_MAP_SCAN) len = PE_MAP_SCAN;
        if (memcmp(a + rva, b + rva, len) != 0) return 0;
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

/* Produce a SizeOfImage buffer under the given interpretation. */
static u8 *build_image(const PE_VIEW *v, const u8 *file_data, PE_LAYOUT layout)
{
    u8 *img;
    u32 i;

    img = (u8 *)calloc(1, (size_t)v->size_image);
    if (!img) return NULL;

    if (layout == PE_LAYOUT_RAW || layout == PE_LAYOUT_IDENTITY) {
        /*
         * IDENTITY uses the same copy as RAW: raw offsets equal RVAs, so the
         * result is the image.  Doing it this way also supports an identity
         * raw file whose SizeOfImage is larger than the file (the sections
         * still cover every byte the model reads).
         */
        memcpy(img, file_data, v->size_headers);
        for (i = 0; i < v->nsec; i++) {
            const MY_SECTION_HEADER *s = &v->sec[i];
            if (!s->SizeOfRawData) continue;
            memcpy(img + s->VirtualAddress,
                   file_data + s->PointerToRawData,
                   s->SizeOfRawData);
        }
    } else {
        /* IMAGE: the input already has image layout. */
        memcpy(img, file_data, v->size_image);
    }
    return img;
}

PE_MAP_STATUS pe_map_open(const u8 *file_data, u32 file_size, PE_MAP *out)
{
    PE_VIEW      v;
    PE_MAP_STATUS st;
    PE_LAYOUT    layout;
    u8          *img = NULL;
    int          all_identity = 1;
    int          raw_ok = 1;
    int          image_ok;
    u32          i;

    if (!file_data || !out) return PE_MAP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    if (file_size > PE_MAP_MAX_FILE) return PE_MAP_ERR_FILE_TOO_LARGE;

    st = parse_view(file_data, file_size, &v);
    if (st != PE_MAP_OK) return st;

    st = validate_sections(&v, &raw_ok);
    if (st != PE_MAP_OK) return st;

    for (i = 0; i < v.nsec; i++) {
        const MY_SECTION_HEADER *s = &v.sec[i];
        if (!s->SizeOfRawData) continue;
        if (s->PointerToRawData != s->VirtualAddress) {
            all_identity = 0;
            break;
        }
    }

    image_ok = (file_size >= v.size_image);

    if (all_identity) {
        /*
         * Raw offsets equal RVAs.  This happens when FileAlignment ==
         * SectionAlignment (some ntdll builds) or for an already-mapped
         * image.  build_image() copies headers and sections, so this also
         * works when SizeOfImage is larger than the file.
         */
        if (!raw_ok) return PE_MAP_ERR_FILE_TOO_SMALL;
        layout = PE_LAYOUT_IDENTITY;
    } else if (raw_ok && !image_ok) {
        layout = PE_LAYOUT_RAW;
    } else if (!raw_ok && image_ok) {
        layout = PE_LAYOUT_IMAGE;
    } else if (raw_ok && image_ok) {
        u32 sraw = probe_export_score(&v, 0);
        u32 simg = probe_export_score(&v, 1);

        if (sraw >= PE_MAP_MIN_NT_STUBS && sraw > simg) {
            layout = PE_LAYOUT_RAW;
        } else if (simg >= PE_MAP_MIN_NT_STUBS && simg > sraw) {
            layout = PE_LAYOUT_IMAGE;
        } else if (sraw >= PE_MAP_MIN_NT_STUBS && simg >= PE_MAP_MIN_NT_STUBS
                   && sraw == simg) {
            /*
             * Both interpretations find the same number of Nt* stubs.  Build
             * both and compare everything gate_build() can read.  If the
             * model-relevant bytes are identical the choice is immaterial;
             * otherwise the input genuinely is ambiguous and must be refused.
             *
             * Tie-break for the label: a file larger than SizeOfImage cannot
             * be a plain mapped image (mapped images are exactly SizeOfImage
             * bytes), so treat it as raw.  Otherwise treat it as an image.
             */
            u8 *raw_img = build_image(&v, file_data, PE_LAYOUT_RAW);
            u8 *img_img = build_image(&v, file_data, PE_LAYOUT_IMAGE);

            if (!raw_img || !img_img) {
                free(raw_img);
                free(img_img);
                return PE_MAP_ERR_ALLOC;
            }
            if (!export_content_equal(&v, raw_img, img_img)) {
                free(raw_img);
                free(img_img);
                return PE_MAP_ERR_LAYOUT_AMBIGUOUS;
            }
            if (file_size > v.size_image) {
                layout = PE_LAYOUT_RAW;
                img    = raw_img;
                free(img_img);
            } else {
                layout = PE_LAYOUT_IMAGE;
                img    = img_img;
                free(raw_img);
            }
        } else {
            return PE_MAP_ERR_LAYOUT_AMBIGUOUS;
        }
    } else {
        return PE_MAP_ERR_SECTION_RANGE;
    }

    if (!img) {
        img = build_image(&v, file_data, layout);
        if (!img) return PE_MAP_ERR_ALLOC;
    }

    /*
     * Post-map sanity check: gate_build() must be able to read the export
     * table and find Nt* stubs at RVAs directly.  This catches a wrong
     * layout choice before the C implementation is compared with the oracle.
     */
    {
        PE_VIEW iv = v;
        u32 score;

        iv.file      = img;
        iv.file_size = v.size_image;
        score = probe_export_score(&iv, 1);
        if (score < PE_MAP_MIN_NT_STUBS) {
            free(img);
            return PE_MAP_ERR_EXPORT_SCORE;
        }
        out->nt_stubs = score;
    }

    out->image      = img;
    out->image_size = v.size_image;
    out->layout     = layout;
    out->sections   = v.nsec;
    return PE_MAP_OK;
}

void pe_map_close(PE_MAP *m)
{
    if (!m) return;
    free(m->image);
    memset(m, 0, sizeof(*m));
}

const char *pe_map_status_str(PE_MAP_STATUS s)
{
    switch (s) {
    case PE_MAP_OK:                   return "OK";
    case PE_MAP_ERR_ARG:              return "ARG";
    case PE_MAP_ERR_FILE_TOO_SMALL:   return "FILE_TOO_SMALL";
    case PE_MAP_ERR_FILE_TOO_LARGE:   return "FILE_TOO_LARGE";
    case PE_MAP_ERR_DOS_MAGIC:        return "DOS_MAGIC";
    case PE_MAP_ERR_LFANEW:           return "LFANEW";
    case PE_MAP_ERR_NT_TRUNCATED:     return "NT_TRUNCATED";
    case PE_MAP_ERR_NT_MAGIC:         return "NT_MAGIC";
    case PE_MAP_ERR_OPT_MAGIC:        return "OPT_MAGIC";
    case PE_MAP_ERR_OPT_SIZE:         return "OPT_SIZE";
    case PE_MAP_ERR_SIZE_IMAGE:       return "SIZE_IMAGE";
    case PE_MAP_ERR_SIZE_HEADERS:     return "SIZE_HEADERS";
    case PE_MAP_ERR_SECTIONS:         return "SECTIONS";
    case PE_MAP_ERR_SECTION_TABLE:    return "SECTION_TABLE";
    case PE_MAP_ERR_SECTION_RANGE:    return "SECTION_RANGE";
    case PE_MAP_ERR_SECTION_OVERLAP:  return "SECTION_OVERLAP";
    case PE_MAP_ERR_NO_EXPORT:        return "NO_EXPORT";
    case PE_MAP_ERR_EXPORT:           return "EXPORT";
    case PE_MAP_ERR_EXPORT_SCORE:     return "EXPORT_SCORE";
    case PE_MAP_ERR_LAYOUT_AMBIGUOUS: return "LAYOUT_AMBIGUOUS";
    case PE_MAP_ERR_ALLOC:            return "ALLOC";
    }
    return "UNKNOWN";
}

const char *pe_layout_str(PE_LAYOUT l)
{
    switch (l) {
    case PE_LAYOUT_NONE:     return "none";
    case PE_LAYOUT_RAW:      return "raw";
    case PE_LAYOUT_IMAGE:    return "image";
    case PE_LAYOUT_IDENTITY: return "identity";
    }
    return "unknown";
}
