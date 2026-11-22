#ifndef LOODER_SHA256_H
#define LOODER_SHA256_H

#include "types.h"

typedef struct {
    u32 state[8];
    u64 bitlen;
    u8  buf[64];
    u32 buflen;
} SHA256_CTX;

void sha256_init(SHA256_CTX *c);
void sha256_update(SHA256_CTX *c, const void *data, usize len);
void sha256_final(SHA256_CTX *c, u8 out[32]);
void sha256_hex(const u8 digest[32], char out[65]);

#endif /* LOODER_SHA256_H */
