/*
 * gate_dump.c — CLI wrapper that calls gate_build() on a loaded PE image
 * and prints the result as JSON on stdout.
 *
 * Usage: gate_dump <ntdll.dll>
 *
 * Output (one JSON object):
 *   {
 *     "path": "...",
 *     "count": N,
 *     "stride": S,
 *     "have_stride": 0|1,
 *     "base": B,
 *     "base_prov": 0|1|2|3,
 *     "entries": [
 *       { "name": "NtXxx", "rva": N, "ssn": N, "conf": N, "own": 0|1,
 *         "probed": 0|1, "gap_before": N },
 *       ...
 *     ]
 *   }
 *
 * Compile (Linux, host-side only — links against the host gate.c):
 *   cc -O2 -Isrc -DTEST_BUILD -o tools/gate_dump tools/gate_dump.c src/gate.c src/pe.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

/* Pull in gate.h and pe.h types (TEST_BUILD suppresses Windows-only sections) */
#include "gate.h"
#include "pe.h"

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
    putchar('"');
    if (!s) { fputs("null", stdout); return; }
    for (; *s; s++) {
        if (*s == '"' || *s == '\\') putchar('\\');
        putchar(*s);
    }
    putchar('"');
}

int main(int argc, char **argv)
{
    FILE   *f;
    long    sz;
    u8     *buf;
    GATE    g;
    int     ret, i;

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

    ret = gate_build((ptr)buf, &g);

    printf("{\n");
    printf("  \"path\": ");  jstr(argv[1]);  printf(",\n");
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
               " \"probed\": %u, \"gap_before\": %u }%s\n",
               (unsigned)e->conf, (unsigned)e->own, e->own_ssn,
               (unsigned)e->probed, (unsigned)e->gap_before,
               (i + 1 < (int)g.count) ? "," : "");
    }
    printf("  ]\n}\n");

    free(buf);
    return (ret > 0) ? 0 : 2;
}
