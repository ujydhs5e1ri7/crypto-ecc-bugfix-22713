/* SPDX-License-Identifier: MIT */
/* Bug 4 PoC: RFC 6979 P-256 deterministic low-S, curve & r/s validation. */
#include "ecc_core.h"

#include <stdio.h>
#include <string.h>

static void from_hex(uint8_t *out, size_t len, const char *hex) {
    for (size_t i = 0; i < len; ++i) {
        unsigned int v = 0U;
        (void)sscanf(hex + 2U * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static void sub_from_n_be(uint8_t out[32], const uint8_t s[32]) {
    static const uint8_t N_BE[32] = {
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17,
        0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51};
    int borrow = 0;
    for (int i = 31; i >= 0; --i) {
        int diff = (int)N_BE[i] - (int)s[i] - borrow;
        if (diff < 0) {
            diff += 256;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out[i] = (uint8_t)diff;
    }
}

int main(void) {
    /* 1. RFC 6979 Appendix A.2.5 private key and expected public key. */
    uint8_t priv[32];
    uint8_t pub[64];
    uint8_t exp_pub[64];
    from_hex(priv, 32U,
             "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
    from_hex(exp_pub, 64U,
             "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
             "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299");
    if (ecc_p256_public_key(pub, priv) != ECC_OK ||
        memcmp(pub, exp_pub, 64U) != 0 ||
        ecc_p256_validate_public_key(pub) != ECC_OK) {
        fprintf(stderr, "FAIL: RFC 6979 A.2.5 public key mismatch\n");
        return 1;
    }

    /* 2. RFC 6979 A.2.5 "sample" (raw S is high -> must emit canonical low-S). */
    uint8_t sig_sample[64];
    uint8_t exp_sample[64];
    from_hex(exp_sample, 64U,
             "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
             "0834e36ad29a83bf2bc9385e491d6099c8fdf9d1ed67aa7ea5f51f93782857a9");
    if (ecc_p256_sign(sig_sample, priv, (const uint8_t *)"sample", 6U) !=
            ECC_OK ||
        memcmp(sig_sample, exp_sample, 64U) != 0) {
        fprintf(stderr, "FAIL: RFC 6979 A.2.5 'sample' low-S sig mismatch\n");
        return 1;
    }
    if (ecc_p256_verify(pub, (const uint8_t *)"sample", 6U, sig_sample) !=
        ECC_OK) {
        fprintf(stderr, "FAIL: verify rejected valid 'sample' signature\n");
        return 1;
    }

    /* Reject malleable high-S (n - s) for "sample". */
    uint8_t high_s[64];
    memcpy(high_s, sig_sample, 32U);
    sub_from_n_be(high_s + 32, sig_sample + 32);
    if (ecc_p256_verify(pub, (const uint8_t *)"sample", 6U, high_s) == ECC_OK) {
        fprintf(stderr, "FAIL: accepted high-S malleable 'sample' signature\n");
        return 1;
    }

    /* 3. RFC 6979 A.2.5 "test" (already low-S) + reject malleable (n - s). */
    uint8_t sig_test[64];
    uint8_t exp_test[64];
    from_hex(exp_test, 64U,
             "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367"
             "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083");
    if (ecc_p256_sign(sig_test, priv, (const uint8_t *)"test", 4U) != ECC_OK ||
        memcmp(sig_test, exp_test, 64U) != 0 ||
        ecc_p256_verify(pub, (const uint8_t *)"test", 4U, sig_test) != ECC_OK) {
        fprintf(stderr, "FAIL: RFC 6979 A.2.5 'test' vector mismatch\n");
        return 1;
    }
    memcpy(high_s, sig_test, 32U);
    sub_from_n_be(high_s + 32, sig_test + 32);
    if (ecc_p256_verify(pub, (const uint8_t *)"test", 4U, high_s) == ECC_OK) {
        fprintf(stderr, "FAIL: accepted high-S malleable 'test' signature\n");
        return 1;
    }

    /* 4. RFC 6979 bits2octets when digest >= n (all 0xff digest). */
    uint8_t ff_digest[32];
    uint8_t sig_ff[64];
    uint8_t exp_ff[64];
    memset(ff_digest, 0xff, 32U);
    from_hex(exp_ff, 64U,
             "1f2adbc54b88764c279f689fc9505959fc9e73e80dc20889a4e0be91865de75b"
             "62ef64991d0403f61bd45f4d1a0fc98eefa16dae5e94bf1d6fc5f1859be60dfc");
    if (ecc_p256_sign_digest(sig_ff, priv, ff_digest) != ECC_OK ||
        memcmp(sig_ff, exp_ff, 64U) != 0 ||
        ecc_p256_verify_digest(pub, ff_digest, sig_ff) != ECC_OK) {
        fprintf(stderr, "FAIL: RFC 6979 digest>=n bits2octets vector\n");
        return 1;
    }

    /* 5. Wycheproof-style invalid r/s (psychic 0/0, 0/1, 1/0, n/1, 1/n, n+1). */
    uint8_t n_be[32];
    from_hex(n_be, 32U,
             "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    uint8_t bad_sigs[6][64];
    memset(bad_sigs, 0, sizeof(bad_sigs));
    bad_sigs[1][63] = 1U;
    bad_sigs[2][31] = 1U;
    memcpy(bad_sigs[3], n_be, 32U);
    bad_sigs[3][63] = 1U;
    bad_sigs[4][31] = 1U;
    memcpy(bad_sigs[4] + 32, n_be, 32U);
    memcpy(bad_sigs[5], n_be, 32U);
    bad_sigs[5][31] += 1U;
    bad_sigs[5][63] = 1U;
    for (int i = 0; i < 6; ++i) {
        if (ecc_p256_verify(pub, (const uint8_t *)"sample", 6U, bad_sigs[i]) ==
            ECC_OK) {
            fprintf(stderr, "FAIL: accepted invalid r/s signature[%d]\n", i);
            return 1;
        }
    }

    /* 6. Invalid-curve, infinity, and out-of-range public key rejection. */
    uint8_t p_be[32];
    from_hex(p_be, 32U,
             "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
    uint8_t bad_pubs[5][64];
    memset(bad_pubs, 0, sizeof(bad_pubs)); /* [0] = (0, 0) infinity */
    memcpy(bad_pubs[1], pub, 64U);
    bad_pubs[1][63] ^= 0x01U; /* [1] = off-curve (Ux, Uy^1) */
    bad_pubs[2][31] = 1U;
    bad_pubs[2][63] = 1U; /* [2] = off-curve (1, 1) */
    memcpy(bad_pubs[3], p_be, 32U);
    memcpy(bad_pubs[3] + 32, pub + 32, 32U); /* [3] = (p, Uy) */
    memcpy(bad_pubs[4], pub, 32U);
    memcpy(bad_pubs[4] + 32, p_be, 32U); /* [4] = (Ux, p) */
    for (int i = 0; i < 5; ++i) {
        if (ecc_p256_validate_public_key(bad_pubs[i]) == ECC_OK ||
            ecc_p256_verify(bad_pubs[i], (const uint8_t *)"sample", 6U,
                            sig_sample) == ECC_OK) {
            fprintf(stderr, "FAIL: accepted invalid P-256 public key[%d]\n", i);
            return 1;
        }
    }

    printf("ECDSA_P256_METRICS_JSON: {\"status\":\"PASS\","
           "\"rfc6979_vectors\":3,\"high_s_rejected\":2,"
           "\"invalid_rs_rejected\":6,\"invalid_curve_rejected\":5}\n");
    return 0;
}
