/* SPDX-License-Identifier: MIT */
/* Baseline smoke tests for ecc_core (must pass before and after fixes). */
#include "ecc_core.h"

#include <stdio.h>
#include <string.h>

static int parse_hex(uint8_t *out, size_t out_len, const char *hex) {
    for (size_t i = 0; i < out_len; ++i) {
        unsigned int v = 0U;
        if (sscanf(hex + 2U * i, "%2x", &v) != 1) {
            return 0;
        }
        out[i] = (uint8_t)v;
    }
    return 1;
}

int main(void) {
    /* 1. SHA-256("abc") and SHA-512("abc") FIPS 180-4 vectors. */
    uint8_t sha256_out[32];
    uint8_t sha256_exp[32];
    ecc_sha256(sha256_out, (const uint8_t *)"abc", 3U);
    parse_hex(
        sha256_exp, 32U,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    if (memcmp(sha256_out, sha256_exp, 32U) != 0) {
        fprintf(stderr, "FAIL: sha256 smoke\n");
        return 1;
    }

    uint8_t sha512_out[64];
    uint8_t sha512_exp[64];
    ecc_sha512(sha512_out, (const uint8_t *)"abc", 3U);
    parse_hex(
        sha512_exp, 64U,
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
    if (memcmp(sha512_out, sha512_exp, 64U) != 0) {
        fprintf(stderr, "FAIL: sha512 smoke\n");
        return 1;
    }

    /* 2. Small canonical GF(2^255 - 19) addition and multiplication. */
    uint8_t a[32] = {7U};
    uint8_t b[32] = {6U};
    uint8_t c[32] = {0U};
    if (ecc_fe25519_mul_mod(c, a, b) != ECC_OK || c[0] != 42U) {
        fprintf(stderr, "FAIL: fe25519 mul smoke\n");
        return 1;
    }

    /* 3. X25519 DH roundtrip on clamped scalars (bit 254 already set). */
    uint8_t sk_a[32];
    uint8_t sk_b[32];
    uint8_t pk_a[32];
    uint8_t pk_b[32];
    uint8_t ss_a[32];
    uint8_t ss_b[32];
    parse_hex(
        sk_a, 32U,
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c5d");
    parse_hex(
        sk_b, 32U,
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e05d");
    if (ecc_x25519_public_key(pk_a, sk_a) != ECC_OK ||
        ecc_x25519_public_key(pk_b, sk_b) != ECC_OK ||
        ecc_x25519(ss_a, sk_a, pk_b) != ECC_OK ||
        ecc_x25519(ss_b, sk_b, pk_a) != ECC_OK ||
        memcmp(ss_a, ss_b, 32U) != 0) {
        fprintf(stderr, "FAIL: x25519 smoke\n");
        return 1;
    }

    /* 4. Ed25519 RFC 8032 empty-message sign/verify roundtrip. */
    uint8_t ed_seed[32];
    uint8_t ed_pub[32];
    uint8_t ed_sig[64];
    parse_hex(
        ed_seed, 32U,
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    if (ecc_ed25519_public_key(ed_pub, ed_seed) != ECC_OK ||
        ecc_ed25519_sign(ed_sig, ed_seed, (const uint8_t *)"", 0U) != ECC_OK ||
        ecc_ed25519_verify(ed_pub, (const uint8_t *)"", 0U, ed_sig) != ECC_OK) {
        fprintf(stderr, "FAIL: ed25519 smoke\n");
        return 1;
    }

    /* 5. ECDSA-P256 public key + sign/verify roundtrip. */
    uint8_t p256_priv[32];
    uint8_t p256_pub[64];
    uint8_t p256_sig[64];
    parse_hex(
        p256_priv, 32U,
        "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
    if (ecc_p256_public_key(p256_pub, p256_priv) != ECC_OK ||
        ecc_p256_sign(p256_sig, p256_priv, (const uint8_t *)"test", 4U) !=
            ECC_OK ||
        ecc_p256_verify(p256_pub, (const uint8_t *)"test", 4U, p256_sig) !=
            ECC_OK) {
        fprintf(stderr, "FAIL: ecdsa_p256 smoke\n");
        return 1;
    }

    printf("SMOKE_BASELINE: PASS\n");
    return 0;
}
