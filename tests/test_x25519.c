/* SPDX-License-Identifier: MIT */
/* Bug 2 PoC: RFC 7748 X25519 vectors, bit-255 masking, & low-order checks. */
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

static int verify_x25519_vec(const char *name, const char *k_hex,
                             const char *u_hex, const char *exp_hex) {
    uint8_t k[32];
    uint8_t u[32];
    uint8_t exp[32];
    uint8_t got[32];
    from_hex(k, 32U, k_hex);
    from_hex(u, 32U, u_hex);
    from_hex(exp, 32U, exp_hex);
    ecc_status_t st = ecc_x25519(got, k, u);
    if (st != ECC_OK || memcmp(got, exp, 32U) != 0) {
        fprintf(stderr, "FAIL [%s]: st=%d got[0]=%02x exp[0]=%02x\n", name,
                (int)st, got[0], exp[0]);
        return 0;
    }
    return 1;
}

int main(void) {
    /* 1. RFC 7748 Section 5.2 vectors (tests clamping + u bit-255 masking). */
    if (!verify_x25519_vec(
            "rfc7748_5.2_v1",
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")) {
        return 1;
    }
    if (!verify_x25519_vec(
            "rfc7748_5.2_v2",
            "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
            "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957")) {
        return 1;
    }

    /* 2. RFC 7748 Section 6.1 Diffie-Hellman + explicit bit-255 u-masking. */
    uint8_t alice_sk[32];
    uint8_t bob_sk[32];
    uint8_t alice_pk[32];
    uint8_t bob_pk[32];
    uint8_t exp_alice_pk[32];
    uint8_t exp_bob_pk[32];
    uint8_t exp_ss[32];
    uint8_t ss1[32];
    uint8_t ss2[32];
    uint8_t ss_hi[32];
    from_hex(alice_sk, 32U,
             "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    from_hex(bob_sk, 32U,
             "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    from_hex(exp_alice_pk, 32U,
             "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    from_hex(exp_bob_pk, 32U,
             "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    from_hex(exp_ss, 32U,
             "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    if (ecc_x25519_public_key(alice_pk, alice_sk) != ECC_OK ||
        memcmp(alice_pk, exp_alice_pk, 32U) != 0) {
        fprintf(stderr, "FAIL: RFC 7748 Sec 6.1 alice_pk\n");
        return 1;
    }
    if (ecc_x25519_public_key(bob_pk, bob_sk) != ECC_OK ||
        memcmp(bob_pk, exp_bob_pk, 32U) != 0) {
        fprintf(stderr, "FAIL: RFC 7748 Sec 6.1 bob_pk\n");
        return 1;
    }
    if (ecc_x25519(ss1, alice_sk, bob_pk) != ECC_OK ||
        ecc_x25519(ss2, bob_sk, alice_pk) != ECC_OK ||
        memcmp(ss1, exp_ss, 32U) != 0 || memcmp(ss2, exp_ss, 32U) != 0) {
        fprintf(stderr, "FAIL: RFC 7748 Sec 6.1 shared secret\n");
        return 1;
    }

    uint8_t bob_pk_bit255[32];
    memcpy(bob_pk_bit255, bob_pk, 32U);
    bob_pk_bit255[31] |= 0x80U;
    if (ecc_x25519(ss_hi, alice_sk, bob_pk_bit255) != ECC_OK ||
        memcmp(ss_hi, exp_ss, 32U) != 0) {
        fprintf(stderr, "FAIL: RFC 7748 Sec 5 bit-255 u-coordinate masking\n");
        return 1;
    }

    /* 3. RFC 7748 Section 5.2 iterated test (1 and 1,000 iterations). */
    uint8_t k_iter[32] = {9U};
    uint8_t u_iter[32] = {9U};
    uint8_t next_k[32];
    uint8_t exp_1[32];
    uint8_t exp_1000[32];
    from_hex(exp_1, 32U,
             "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079");
    from_hex(exp_1000, 32U,
             "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
    for (int iter = 1; iter <= 1000; ++iter) {
        if (ecc_x25519(next_k, k_iter, u_iter) != ECC_OK) {
            fprintf(stderr, "FAIL: iterated x25519 error at %d\n", iter);
            return 1;
        }
        memcpy(u_iter, k_iter, 32U);
        memcpy(k_iter, next_k, 32U);
        if (iter == 1 && memcmp(k_iter, exp_1, 32U) != 0) {
            fprintf(stderr, "FAIL: RFC 7748 1-iter mismatch\n");
            return 1;
        }
    }
    if (memcmp(k_iter, exp_1000, 32U) != 0) {
        fprintf(stderr, "FAIL: RFC 7748 1000-iter mismatch\n");
        return 1;
    }

    /* 4. Reject all 14 low-order Curve25519 points with ECC_ERR_LOW_ORDER. */
    static const char *LOW_ORDER_HEX[14] = {
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "0100000000000000000000000000000000000000000000000000000000000080",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    };
    uint8_t zero[32] = {0};
    for (int i = 0; i < 14; ++i) {
        uint8_t bad_u[32];
        uint8_t out[32];
        memset(out, 0xaa, 32U);
        from_hex(bad_u, 32U, LOW_ORDER_HEX[i]);
        ecc_status_t st = ecc_x25519(out, alice_sk, bad_u);
        if (st != ECC_ERR_LOW_ORDER || memcmp(out, zero, 32U) != 0) {
            fprintf(stderr, "FAIL: low-order point[%d] returned st=%d\n", i,
                    (int)st);
            return 1;
        }
    }

    printf("X25519_METRICS_JSON: {\"status\":\"PASS\",\"rfc7748_vectors\":4,"
           "\"iter_1000\":\"ok\",\"low_order_rejected\":14}\n");
    return 0;
}
