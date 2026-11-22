/*
 * gate_dump.c — CLI wrapper that maps a PE file into image layout, calls the
 * unchanged gate_build() implementation, and prints the result as JSON.
 *
 * Usage: gate_dump <ntdll.dll>
 *
 * The input may be a raw on-disk PE file or an already-mapped image.  Raw
 * files are normalised by pe_map_open() before gate_build() interprets RVAs.
 *
 * Output (one JSON object):
 *   {
 *     "tool": "gate_dump",
 *     "version": "4.0.0",
 *     "path": "...",
 *     "input_sha256": "...",
 *     "input_size": N,
 *     "mapper_status": "OK",
 *     "layout": "raw" | "image" | "identity",
 *     "image_size": N,
 *     "mapped_sha256": "...",
 *     "sections": N,
 *     "nt_stubs": N,
 *     "gate_build_ret": N,
 *     "count": N,
 *     "stride": S,
 *     "have_stride": 0|1,
 *     "base": B,
 *     "base_prov": 0|1|2|3,
 *     "anchors": N,
 *     "entries": [
 *       { "name": "NtXxx", "rva": N, "ssn": N|null, "conf": N, "own": 0|1,
 *         "own_ssn": N, "probed": 0|1, "gap_before": N, "syscall_off": N },
 *       ...
 *     ]
 *   }
 *
 * On mapper failure the object contains tool/version/path/input_sha256/
 * input_size/mapper_status/error and no entries; exit code is 3.
 *
 * Exit codes: 0 = modelled, 1 = usage/IO, 2 = gate_build returned 0,
 *             3 = PE mapper rejected the input.
 *
 * Compile (Linux, host-side only):
 *   cc -O2 -Wall -Wextra -Werror -DTEST_BUILD -Isrc -Itools \
 *      -o tools/gate_dump tools/gate_dump.c tools/pe_map.c tools/sha256.c \
 *      src/gate.c src/pe.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#include "gate.h"
#include "pe.h"
#include "pe_map.h"
#include "sha256.h"

#define GATE_DUMP_VERSION "4.0.0"

static long fsize(FILE *f)
{
    long pos, end;
    pos = ftell(f);
    fseek(f, 0, SEEK_END);
    end = ftell(f);
    fseek(f, pos, SEEK_SET);
    return end;
}

static void jstr(const char *s)
{
    if (!s) {
        fputs("null", stdout);
        return;
    }
    putchar('"');
    for (; *s; s++) {
        unsigned char ch = (unsigned char)*s;
        if (ch == '"' || ch == '\\') {
            putchar('\\');
            putchar(ch);
        } else if (ch < 0x20) {
            printf("\\u%04x", ch);
        } else {
            putchar(ch);
        }
    }
    putchar('"');
}

static void sha256_of(const u8 *data, usize len, char out[65])
{
    SHA256_CTX ctx;
    u8 digest[32];

    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, digest);
    sha256_hex(digest, out);
}

int main(int argc, char **argv)
{
    FILE       *f;
    long        sz;
    u8         *buf;
    PE_MAP      map;
    PE_MAP_STATUS mst;
    GATE        g;
    char        input_sha[65], mapped_sha[65];
    int         ret, i;

    if (argc < 2) {
        fprintf(stderr, "Usage: gate_dump <ntdll.dll>\n");
        return 1;
    }

    f = fopen(argv[1], "rb");
    if (!f) {
        fprintf(stderr, "gate_dump: cannot open %s: %s\n", argv[1], strerror(errno));
        return 1;
    }
    sz = fsize(f);
    if (sz <= 0) {
        fclose(f);
        fprintf(stderr, "gate_dump: empty or unreadable file\n");
        return 1;
    }
    if ((unsigned long)sz > (unsigned long)PE_MAP_MAX_FILE) {
        fclose(f);
        fprintf(stderr, "gate_dump: file too large (%ld bytes, max %u)\n",
                sz, (unsigned)PE_MAP_MAX_FILE);
        return 1;
    }
    buf = (u8 *)malloc((size_t)sz);
    if (!buf) {
        fclose(f);
        fprintf(stderr, "gate_dump: out of memory\n");
        return 1;
    }
    if ((long)fread(buf, 1, (size_t)sz, f) != sz) {
        fclose(f);
        free(buf);
        fprintf(stderr, "gate_dump: read error\n");
        return 1;
    }
    fclose(f);

    sha256_of(buf, (usize)sz, input_sha);

    mst = pe_map_open(buf, (u32)sz, &map);
    if (mst != PE_MAP_OK) {
        printf("{\n");
        printf("  \"tool\": \"gate_dump\",\n");
        printf("  \"version\": \"%s\",\n", GATE_DUMP_VERSION);
        printf("  \"path\": "); jstr(argv[1]); printf(",\n");
        printf("  \"input_sha256\": \"%s\",\n", input_sha);
        printf("  \"input_size\": %ld,\n", sz);
        printf("  \"mapper_status\": \"%s\",\n", pe_map_status_str(mst));
        printf("  \"error\": \"PE mapper rejected the input\"\n");
        printf("}\n");
        free(buf);
        return 3;
    }

    sha256_of(map.image, (usize)map.image_size, mapped_sha);
    ret = gate_build((ptr)map.image, &g);

    printf("{\n");
    printf("  \"tool\": \"gate_dump\",\n");
    printf("  \"version\": \"%s\",\n", GATE_DUMP_VERSION);
    printf("  \"path\": ");  jstr(argv[1]);  printf(",\n");
    printf("  \"input_sha256\": \"%s\",\n", input_sha);
    printf("  \"input_size\": %ld,\n", sz);
    printf("  \"mapper_status\": \"OK\",\n");
    printf("  \"layout\": \"%s\",\n", pe_layout_str(map.layout));
    printf("  \"image_size\": %u,\n", map.image_size);
    printf("  \"mapped_sha256\": \"%s\",\n", mapped_sha);
    printf("  \"sections\": %u,\n", map.sections);
    printf("  \"nt_stubs\": %u,\n", map.nt_stubs);
    printf("  \"gate_build_ret\": %d,\n", ret);
    printf("  \"count\": %u,\n", g.count);
    printf("  \"stride\": %u,\n", g.stride);
    printf("  \"have_stride\": %u,\n", (unsigned)g.have_stride);
    printf("  \"base\": %u,\n", g.base);
    printf("  \"base_prov\": %u,\n", (unsigned)g.base_prov);
    printf("  \"anchors\": %u,\n", g.anchors);
    printf("  \"entries\": [\n");
    for (i = 0; i < (int)g.count; i++) {
        const GATE_ENTRY *e = &g.e[i];
        printf("    { \"name\": ");
        jstr(e->name);
        printf(", \"rva\": %u, \"ssn\": ", e->rva);
        if (e->ssn == GATE_BASE_UNKNOWN)
            printf("null");
        else
            printf("%u", e->ssn);
        printf(", \"conf\": %u, \"own\": %u, \"own_ssn\": %u,"
               " \"probed\": %u, \"gap_before\": %u, \"syscall_off\": %u }%s\n",
               (unsigned)e->conf, (unsigned)e->own, e->own_ssn,
               (unsigned)e->probed, e->gap_before, (unsigned)e->syscall_off,
               (i + 1 < (int)g.count) ? "," : "");
    }
    printf("  ]\n}\n");

    pe_map_close(&map);
    free(buf);
    return (ret > 0) ? 0 : 2;
}
