/* SPDX-License-Identifier: MIT */
/* Bug 3 PoC: RFC 8032 Ed25519 vectors, S<L, y<p, & cofactor-8 torsion checks. */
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

static int check_rfc8032_vec(const char *label, const char *seed_hex,
                             const uint8_t *msg, size_t msg_len,
                             const char *pub_hex, const char *sig_hex) {
    uint8_t seed[32];
    uint8_t exp_pub[32];
    uint8_t exp_sig[64];
    uint8_t pub[32];
    uint8_t sig[64];
    from_hex(seed, 32U, seed_hex);
    from_hex(exp_pub, 32U, pub_hex);
    from_hex(exp_sig, 64U, sig_hex);

    if (ecc_ed25519_public_key(pub, seed) != ECC_OK ||
        memcmp(pub, exp_pub, 32U) != 0) {
        fprintf(stderr, "FAIL [%s]: public key mismatch\n", label);
        return 0;
    }
    if (ecc_ed25519_sign(sig, seed, msg, msg_len) != ECC_OK ||
        memcmp(sig, exp_sig, 64U) != 0) {
        fprintf(stderr, "FAIL [%s]: signature mismatch\n", label);
        return 0;
    }
    if (ecc_ed25519_verify(pub, msg, msg_len, sig) != ECC_OK) {
        fprintf(stderr, "FAIL [%s]: valid signature rejected\n", label);
        return 0;
    }
    return 1;
}

int main(void) {
    /* 1. Official RFC 8032 Section 7.1 test vectors 1, 2, 3. */
    static const uint8_t M2[1] = {0x72U};
    static const uint8_t M3[2] = {0xafU, 0x82U};
    if (!check_rfc8032_vec(
            "rfc8032_tv1",
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            (const uint8_t *)"", 0U,
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")) {
        return 1;
    }
    if (!check_rfc8032_vec(
            "rfc8032_tv2",
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            M2, sizeof(M2),
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")) {
        return 1;
    }
    if (!check_rfc8032_vec(
            "rfc8032_tv3",
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            M3, sizeof(M3),
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a")) {
        return 1;
    }

    /* 2. Reject malleable signatures S + L, S + 2L, S = L, S = 2^256 - 1. */
    uint8_t pub1[32];
    uint8_t sig1[64];
    uint8_t mal[64];
    from_hex(pub1, 32U,
             "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    from_hex(sig1, 64U,
             "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
             "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    memcpy(mal, sig1, 64U);
    add_l_le(mal + 32, sig1 + 32);
    if (ecc_ed25519_verify(pub1, (const uint8_t *)"", 0U, mal) == ECC_OK) {
        fprintf(stderr, "FAIL: accepted malleable S + L signature\n");
        return 1;
    }
    add_l_le(mal + 32, mal + 32);
    if (ecc_ed25519_verify(pub1, (const uint8_t *)"", 0U, mal) == ECC_OK) {
        fprintf(stderr, "FAIL: accepted malleable S + 2L signature\n");
        return 1;
    }
    uint8_t zero32[32] = {0};
    add_l_le(mal + 32, zero32);
    if (ecc_ed25519_verify(pub1, (const uint8_t *)"", 0U, mal) == ECC_OK) {
        fprintf(stderr, "FAIL: accepted S == L signature\n");
        return 1;
    }
    memset(mal + 32, 0xff, 32U);
    if (ecc_ed25519_verify(pub1, (const uint8_t *)"", 0U, mal) == ECC_OK) {
        fprintf(stderr, "FAIL: accepted S == 2^256 - 1 signature\n");
        return 1;
    }

    /* 3. Reject non-canonical y >= p and non-canonical -0 (x==0, sign==1). */
    static const char *NON_CANON_PT[5] = {
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0100000000000000000000000000000000000000000000000000000000000080",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    };
    for (int i = 0; i < 5; ++i) {
        uint8_t bad_pt[32];
        uint8_t forge[64] = {0};
        from_hex(bad_pt, 32U, NON_CANON_PT[i]);
        memcpy(forge, bad_pt, 32U);
        if (ecc_ed25519_verify(bad_pt, M2, 1U, forge) == ECC_OK) {
            fprintf(stderr, "FAIL: accepted non-canonical point[%d]\n", i);
            return 1;
        }
    }

    /* 4. Reject all 8 small-order Ed25519 torsion points as A or R. */
    static const char *SMALL8[8] = {
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    };
    uint8_t id_pt[32];
    from_hex(id_pt, 32U, SMALL8[0]);
    for (int i = 0; i < 8; ++i) {
        uint8_t t_pt[32];
        uint8_t forge[64] = {0};
        from_hex(t_pt, 32U, SMALL8[i]);
        memcpy(forge, id_pt, 32U);
        if (ecc_ed25519_verify(t_pt, M3, 2U, forge) == ECC_OK) {
            fprintf(stderr, "FAIL: accepted small-order pub[%d]\n", i);
            return 1;
        }
        memcpy(forge, t_pt, 32U);
        if (ecc_ed25519_verify(t_pt, M3, 2U, forge) == ECC_OK) {
            fprintf(stderr, "FAIL: accepted small-order R=A[%d]\n", i);
            return 1;
        }
    }

    /* 5. Reject tampered message or bit-flipped signature. */
    uint8_t bad_sig[64];
    memcpy(bad_sig, sig1, 64U);
    bad_sig[0] ^= 0x01U;
    if (ecc_ed25519_verify(pub1, (const uint8_t *)"", 0U, bad_sig) == ECC_OK ||
        ecc_ed25519_verify(pub1, M2, 1U, sig1) == ECC_OK) {
        fprintf(stderr, "FAIL: accepted tampered Ed25519 signature/msg\n");
        return 1;
    }

    printf("ED25519_METRICS_JSON: {\"status\":\"PASS\",\"rfc8032_vectors\":3,"
           "\"malleable_rejected\":4,\"non_canonical_rejected\":5,"
           "\"small_order_rejected\":8}\n");
    return 0;
}
