/* SPDX-License-Identifier: MIT */
/* Clean-room FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, and CT helpers. */
#include "ecc_internal.h"

#include <string.h>

static const uint32_t SHA256_K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU,
    0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U, 0xd807aa98U, 0x12835b01U,
    0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U,
    0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U,
    0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U,
    0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
    0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U,
    0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U, 0x1e376c08U,
    0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU,
    0x682e6ff3U, 0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U};

static uint32_t rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32U - n));
}

static uint32_t load_be32(const uint8_t p[4]) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void store_be32(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

int ecc_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len) {
    if (a == NULL || b == NULL) {
        return 0;
    }
    uint32_t diff = 0U;
    for (size_t i = 0; i < len; ++i) {
        diff |= (uint32_t)(a[i] ^ b[i]);
    }
    return (int)((diff - 1U) >> 31);
}

int ecc_ct_is_zero(const uint8_t *buf, size_t len) {
    if (buf == NULL) {
        return 0;
    }
    uint32_t acc = 0U;
    for (size_t i = 0; i < len; ++i) {
        acc |= (uint32_t)buf[i];
    }
    return (int)((acc - 1U) >> 31);
}

static void sha256_compress(ecc_sha256_ctx_t *ctx, const uint8_t blk[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = load_be32(blk + (size_t)i * 4U);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7U) ^ rotr32(w[i - 15], 18U) ^
                      (w[i - 15] >> 3U);
        uint32_t s1 = rotr32(w[i - 2], 17U) ^ rotr32(w[i - 2], 19U) ^
                      (w[i - 2] >> 10U);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t s1 = rotr32(e, 6U) ^ rotr32(e, 11U) ^ rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + SHA256_K[i] + w[i];
        uint32_t s0 = rotr32(a, 2U) ^ rotr32(a, 13U) ^ rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

void ecc_sha256_init(ecc_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
    ctx->total_len = 0U;
    ctx->buf_len = 0U;
}

void ecc_sha256_update(ecc_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (len == 0U || data == NULL) {
        return;
    }
    ctx->total_len += (uint64_t)len;
    size_t offset = 0U;
    if (ctx->buf_len > 0U) {
        size_t need = 64U - ctx->buf_len;
        size_t take = len < need ? len : need;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        offset += take;
        if (ctx->buf_len == 64U) {
            sha256_compress(ctx, ctx->buf);
            ctx->buf_len = 0U;
        }
    }
    while (offset + 64U <= len) {
        sha256_compress(ctx, data + offset);
        offset += 64U;
    }
    if (offset < len) {
        ctx->buf_len = len - offset;
        memcpy(ctx->buf, data + offset, ctx->buf_len);
    }
}

void ecc_sha256_final(ecc_sha256_ctx_t *ctx, uint8_t out[32]) {
    uint64_t total_bits = ctx->total_len * 8ULL;
    ctx->buf[ctx->buf_len++] = 0x80U;
    if (ctx->buf_len > 56U) {
        memset(ctx->buf + ctx->buf_len, 0, 64U - ctx->buf_len);
        sha256_compress(ctx, ctx->buf);
        ctx->buf_len = 0U;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56U - ctx->buf_len);
    store_be32(ctx->buf + 56, (uint32_t)(total_bits >> 32));
    store_be32(ctx->buf + 60, (uint32_t)total_bits);
    sha256_compress(ctx, ctx->buf);
    for (int i = 0; i < 8; ++i) {
        store_be32(out + (size_t)i * 4U, ctx->state[i]);
    }
}

void ecc_sha256(uint8_t out[32], const uint8_t *data, size_t len) {
    ecc_sha256_ctx_t ctx;
    ecc_sha256_init(&ctx);
    ecc_sha256_update(&ctx, data, len);
    ecc_sha256_final(&ctx, out);
}

void ecc_hmac_sha256(uint8_t out[32], const uint8_t *key, size_t key_len,
                     const uint8_t *data, size_t data_len) {
    uint8_t k_block[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[32];

    memset(k_block, 0, sizeof(k_block));
    if (key_len > 64U) {
        ecc_sha256(k_block, key, key_len);
    } else if (key_len > 0U && key != NULL) {
        memcpy(k_block, key, key_len);
    }
    for (size_t i = 0; i < 64U; ++i) {
        ipad[i] = (uint8_t)(k_block[i] ^ 0x36U);
        opad[i] = (uint8_t)(k_block[i] ^ 0x5cU);
    }

    ecc_sha256_ctx_t ctx;
    ecc_sha256_init(&ctx);
    ecc_sha256_update(&ctx, ipad, sizeof(ipad));
    ecc_sha256_update(&ctx, data, data_len);
    ecc_sha256_final(&ctx, inner);

    ecc_sha256_init(&ctx);
    ecc_sha256_update(&ctx, opad, sizeof(opad));
    ecc_sha256_update(&ctx, inner, sizeof(inner));
    ecc_sha256_final(&ctx, out);
}
