/* SPDX-License-Identifier: MIT */
/* Bug 1 PoC: GF(2^255 - 19) canonical reduction & modular arithmetic tests. */
#include "ecc_core.h"

#include <stdio.h>
#include <string.h>

static uint64_t splitmix64(uint64_t *state) {
    uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void fill_prng(uint8_t out[32], uint64_t *st) {
    for (int i = 0; i < 4; ++i) {
        uint64_t v = splitmix64(st);
        for (int j = 0; j < 8; ++j) {
            out[i * 8 + j] = (uint8_t)(v >> (unsigned int)(j * 8));
        }
    }
}

/* Return 1 iff 32-byte little-endian x < p = 2^255 - 19. */
static int is_canonical_fe(const uint8_t x[32]) {
    static const uint8_t P[32] = {
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f};
    for (int i = 31; i >= 0; --i) {
        if (x[i] < P[i]) {
            return 1;
        }
        if (x[i] > P[i]) {
            return 0;
        }
    }
    return 0;
}

static int check_eq(const char *label, const uint8_t got[32],
                    const uint8_t exp[32]) {
    if (memcmp(got, exp, 32U) != 0) {
        fprintf(stderr, "FAIL [%s]: mismatch (got[0]=%02x got[31]=%02x "
                        "exp[0]=%02x exp[31]=%02x)\n",
                label, got[0], got[31], exp[0], exp[31]);
        return 0;
    }
    return 1;
}

int main(void) {
    uint8_t p_bytes[32];
    memset(p_bytes, 0xff, 32U);
    p_bytes[0] = 0xedU;
    p_bytes[31] = 0x7fU;

    /* 1. All 19 non-canonical edge values [2^255 - 19, 2^255 - 1]. */
    for (unsigned int k = 0U; k < 19U; ++k) {
        uint8_t in[32];
        uint8_t out[32];
        uint8_t exp[32] = {0};
        memcpy(in, p_bytes, 32U);
        in[0] = (uint8_t)(0xedU + k);
        exp[0] = (uint8_t)k;
        if (ecc_fe25519_reduce(out, in) != ECC_OK ||
            !check_eq("edge_p_plus_k", out, exp)) {
            return 1;
        }
    }

    /* 2. Boundary values: p - 1, 2^255 (== 19), 2^256 - 1 (== 37). */
    uint8_t p_minus_1[32];
    memcpy(p_minus_1, p_bytes, 32U);
    p_minus_1[0] = 0xecU;
    uint8_t out[32];
    if (ecc_fe25519_reduce(out, p_minus_1) != ECC_OK ||
        !check_eq("p_minus_1", out, p_minus_1)) {
        return 1;
    }

    uint8_t two255[32] = {0};
    two255[31] = 0x80U;
    uint8_t exp19[32] = {19U};
    if (ecc_fe25519_reduce(out, two255) != ECC_OK ||
        !check_eq("2^255_mod_p", out, exp19)) {
        return 1;
    }

    uint8_t all_ff[32];
    memset(all_ff, 0xff, 32U);
    uint8_t exp37[32] = {37U};
    if (ecc_fe25519_reduce(out, all_ff) != ECC_OK ||
        !check_eq("2^256-1_mod_p", out, exp37)) {
        return 1;
    }

    /* 3. Arithmetic crossing p: (p-1)+1==0, (p-1)+19==18, (p-1)^2==1, p*7==0. */
    uint8_t one[32] = {1U};
    uint8_t zero[32] = {0U};
    uint8_t exp18[32] = {18U};
    uint8_t seven[32] = {7U};
    if (ecc_fe25519_add_mod(out, p_minus_1, one) != ECC_OK ||
        !check_eq("(p-1)+1", out, zero)) {
        return 1;
    }
    if (ecc_fe25519_add_mod(out, p_minus_1, exp19) != ECC_OK ||
        !check_eq("(p-1)+19", out, exp18)) {
        return 1;
    }
    if (ecc_fe25519_mul_mod(out, p_minus_1, p_minus_1) != ECC_OK ||
        !check_eq("(p-1)^2", out, one)) {
        return 1;
    }
    if (ecc_fe25519_mul_mod(out, p_bytes, seven) != ECC_OK ||
        !check_eq("p*7", out, zero)) {
        return 1;
    }

    /* 4. Deterministic fuzzing (seed=422713): canonical output + mod-p inv. */
    uint64_t rng = ECC_BUILD_SEED ^ 0xfe25519ULL;
    for (int i = 0; i < 100; ++i) {
        uint8_t a[32];
        uint8_t b[32];
        uint8_t ra[32];
        uint8_t rap[32];
        uint8_t ab[32];
        uint8_t ba[32];
        fill_prng(a, &rng);
        fill_prng(b, &rng);
        if (ecc_fe25519_reduce(ra, a) != ECC_OK || !is_canonical_fe(ra)) {
            fprintf(stderr, "FAIL: non-canonical reduce at iter %d\n", i);
            return 1;
        }
        if (ecc_fe25519_add_mod(rap, ra, p_bytes) != ECC_OK ||
            !check_eq("a+p==a", rap, ra)) {
            return 1;
        }
        if (ecc_fe25519_mul_mod(ab, a, b) != ECC_OK ||
            ecc_fe25519_mul_mod(ba, b, a) != ECC_OK || !is_canonical_fe(ab) ||
            !check_eq("a*b==b*a", ab, ba)) {
            return 1;
        }
    }

    printf("FE25519_METRICS_JSON: "
           "{\"status\":\"PASS\",\"edge_vectors\":19,\"fuzz_pairs\":100}\n");
    return 0;
}
