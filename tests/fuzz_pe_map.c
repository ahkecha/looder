#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pe_map.h"
#include "gate.h"

static unsigned long long seed = 0x123456789abcdefULL;
static unsigned rnd(void)
{
    seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
    return (unsigned)(seed >> 33);
}

static void try_one(const unsigned char *buf, unsigned n)
{
    PE_MAP m;
    PE_MAP_STATUS st = pe_map_open(buf, n, &m);
    if (st == PE_MAP_OK) {
        GATE g;
        int r = gate_build((ptr)m.image, &g);
        if (r > 0) {
            volatile unsigned sink = g.count + g.stride + g.base;
            (void)sink;
        }
        pe_map_close(&m);
    }
}

int main(int argc, char **argv)
{
    FILE *f;
    long sz;
    unsigned char *base;
    int iter;

    if (argc < 2) return 1;
    f = fopen(argv[1], "rb");
    if (!f) return 1;
    fseek(f, 0, SEEK_END); sz = ftell(f); fseek(f, 0, SEEK_SET);
    base = malloc((size_t)sz);
    if (!base) return 1;
    if (fread(base, 1, (size_t)sz, f) != (size_t)sz) return 1;
    fclose(f);

    for (iter = 0; iter < 20000; iter++) {
        unsigned char *tmp = malloc((size_t)sz);
        unsigned mode = rnd() % 4;
        unsigned k;
        if (!tmp) return 1;
        memcpy(tmp, base, (size_t)sz);
        if (mode == 0) {
            unsigned n = rnd() % ((unsigned)sz + 1);
            try_one(tmp, n);
        } else {
            unsigned muts = 1 + rnd() % 32;
            for (k = 0; k < muts; k++) {
                unsigned off = rnd() % (unsigned)sz;
                tmp[off] ^= (unsigned char)(1u << (rnd() % 8));
            }
            try_one(tmp, (unsigned)sz);
        }
        free(tmp);
    }

    for (iter = 0; iter < 5000; iter++) {
        unsigned n = rnd() % 4096;
        unsigned char *tmp = malloc(n ? n : 1);
        unsigned i;
        if (!tmp) return 1;
        for (i = 0; i < n; i++) tmp[i] = (unsigned char)rnd();
        try_one(tmp, n);
        free(tmp);
    }

    free(base);
    printf("fuzz done\n");
    return 0;
}
