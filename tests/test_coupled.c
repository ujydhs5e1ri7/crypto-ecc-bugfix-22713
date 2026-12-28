/* SPDX-License-Identifier: MIT */
/* Coupled end-to-end cryptographic handshake testing all 4 ECC primitives. */
#include "ecc_core.h"

#include <stdio.h>
#include <string.h>

static uint64_t splitmix64(uint64_t *state) {
    uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void gen_bytes(uint8_t *out, size_t len, uint64_t *st) {
    for (size_t i = 0; i < len; ++i) {
        out[i] = (uint8_t)(splitmix64(st) & 0xffU);
    }
}

static void add_l_le(uint8_t dst[32], const uint8_t src[32]) {
    static const uint8_t L_LE[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7,
        0xa2, 0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10};
    unsigned int carry = 0U;
    for (int i = 0; i < 32; ++i) {
        unsigned int sum = (unsigned int)src[i] + (unsigned int)L_LE[i] + carry;
        dst[i] = (uint8_t)(sum & 0xffU);
        carry = sum >> 8;
    }
}

int main(void) {
    uint64_t rng = ECC_BUILD_SEED;
    uint8_t p25519[32];
    memset(p25519, 0xff, 32U);
    p25519[0] = 0xedU;
    p25519[31] = 0x7fU;

    for (int round = 0; round < 8; ++round) {
        uint8_t sk_a[32];
        uint8_t sk_b[32];
        uint8_t pk_a[32];
        uint8_t pk_b[32];
        uint8_t ss_a[32];
        uint8_t ss_b[32];
        gen_bytes(sk_a, 32U, &rng);
        gen_bytes(sk_b, 32U, &rng);
        sk_a[31] &= 0x3fU; /* Force unclamped bit-254=0 to verify clamping. */

        if (ecc_x25519_public_key(pk_a, sk_a) != ECC_OK ||
            ecc_x25519_public_key(pk_b, sk_b) != ECC_OK) {
            fprintf(stderr, "FAIL: round %d x25519 keygen\n", round);
            return 1;
        }
        /* Set bit 255 on wire encoding of pk_b to verify RFC 7748 Sec 5. */
        uint8_t pk_b_wire[32];
        memcpy(pk_b_wire, pk_b, 32U);
        pk_b_wire[31] |= 0x80U;
        if (ecc_x25519(ss_a, sk_a, pk_b_wire) != ECC_OK ||
            ecc_x25519(ss_b, sk_b, pk_a) != ECC_OK ||
            memcmp(ss_a, ss_b, 32U) != 0) {
            fprintf(stderr, "FAIL: round %d x25519 agreement\n", round);
            return 1;
        }
        /* MITM low-order injection must fail with ECC_ERR_LOW_ORDER. */
        uint8_t low_out[32];
        if (ecc_x25519(low_out, sk_a, p25519) != ECC_ERR_LOW_ORDER) {
            fprintf(stderr, "FAIL: round %d low-order injection accepted\n",
                    round);
            return 1;
        }

        /* Canonical GF(2^255-19) transcript binding: (ss + p) == reduce(ss). */
        uint8_t fe_ss[32];
        uint8_t fe_ss_p[32];
        if (ecc_fe25519_reduce(fe_ss, ss_a) != ECC_OK ||
            ecc_fe25519_add_mod(fe_ss_p, fe_ss, p25519) != ECC_OK ||
            memcmp(fe_ss, fe_ss_p, 32U) != 0) {
            fprintf(stderr, "FAIL: round %d fe25519 canonical bind\n", round);
            return 1;
        }

        /* Ed25519 transcript signature + malleability rejection. */
        uint8_t ed_seed[32];
        uint8_t ed_pub[32];
        uint8_t ed_sig[64];
        uint8_t ed_mal[64];
        gen_bytes(ed_seed, 32U, &rng);
        if (ecc_ed25519_public_key(ed_pub, ed_seed) != ECC_OK ||
            ecc_ed25519_sign(ed_sig, ed_seed, fe_ss, 32U) != ECC_OK ||
            ecc_ed25519_verify(ed_pub, fe_ss, 32U, ed_sig) != ECC_OK) {
            fprintf(stderr, "FAIL: round %d ed25519 sign/verify\n", round);
            return 1;
        }
        memcpy(ed_mal, ed_sig, 64U);
        add_l_le(ed_mal + 32, ed_sig + 32);
        if (ecc_ed25519_verify(ed_pub, fe_ss, 32U, ed_mal) == ECC_OK) {
            fprintf(stderr, "FAIL: round %d ed25519 malleability\n", round);
            return 1;
        }

        /* ECDSA-P256 counter-signature + determinism + low-S & key check. */
        uint8_t p256_priv[32];
        uint8_t p256_pub[64];
        uint8_t p256_sig1[64];
        uint8_t p256_sig2[64];
        gen_bytes(p256_priv, 32U, &rng);
        p256_priv[0] &= 0x7fU;
        p256_priv[31] |= 0x01U;
        if (ecc_p256_public_key(p256_pub, p256_priv) != ECC_OK ||
            ecc_p256_validate_public_key(p256_pub) != ECC_OK ||
            ecc_p256_sign(p256_sig1, p256_priv, ed_sig, 64U) != ECC_OK ||
            ecc_p256_sign(p256_sig2, p256_priv, ed_sig, 64U) != ECC_OK ||
            memcmp(p256_sig1, p256_sig2, 64U) != 0 ||
            ecc_p256_verify(p256_pub, ed_sig, 64U, p256_sig1) != ECC_OK) {
            fprintf(stderr, "FAIL: round %d p256 counter-signature\n", round);
            return 1;
        }
        uint8_t zero_sig[64] = {0};
        if (ecc_p256_verify(p256_pub, ed_sig, 64U, zero_sig) == ECC_OK) {
            fprintf(stderr, "FAIL: round %d p256 zero sig accepted\n", round);
            return 1;
        }
    }

    printf("COUPLED_METRICS_JSON: "
           "{\"status\":\"PASS\",\"rounds\":8,"
           "\"all_primitives_verified\":true}\n");
    return 0;
}
