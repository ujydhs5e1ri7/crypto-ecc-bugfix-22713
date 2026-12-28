/* SPDX-License-Identifier: MIT */
/* X25519 scalar multiplication on Curve25519 (RFC 7748). */
#include "ecc_internal.h"

#include <string.h>

ecc_status_t ecc_x25519(uint8_t out[32], const uint8_t scalar[32],
                        const uint8_t u_coord[32]) {
    if (out == NULL || scalar == NULL || u_coord == NULL) {
        return ECC_ERR_INVALID_ARG;
    }

    uint8_t e[32];
    uint8_t u[32];
    memcpy(e, scalar, 32U);
    memcpy(u, u_coord, 32U);

    /* Partial scalar clamping (misses bit-254 set and u bit-255 mask). */
    e[0] &= 248U;
    e[31] &= 127U;

    ecc_fe25519_t x1;
    ecc_fe25519_t x2;
    ecc_fe25519_t z2;
    ecc_fe25519_t x3;
    ecc_fe25519_t z3;
    ecc_fe25519_t a;
    ecc_fe25519_t aa;
    ecc_fe25519_t b;
    ecc_fe25519_t bb;
    ecc_fe25519_t diff_e;
    ecc_fe25519_t c;
    ecc_fe25519_t d;
    ecc_fe25519_t da;
    ecc_fe25519_t cb;
    ecc_fe25519_t tmp;

    ecc_fe_frombytes(&x1, u);
    ecc_fe_one(&x2);
    ecc_fe_zero(&z2);
    ecc_fe_copy(&x3, &x1);
    ecc_fe_one(&z3);

    uint32_t swap = 0U;
    for (int t = 254; t >= 0; --t) {
        uint32_t bit = ((uint32_t)e[t / 8] >> (unsigned int)(t & 7)) & 1U;
        swap ^= bit;
        if (swap) {
            ecc_fe_copy(&tmp, &x2);
            ecc_fe_copy(&x2, &x3);
            ecc_fe_copy(&x3, &tmp);
            ecc_fe_copy(&tmp, &z2);
            ecc_fe_copy(&z2, &z3);
            ecc_fe_copy(&z3, &tmp);
        }
        swap = bit;

        ecc_fe_add(&a, &x2, &z2);
        ecc_fe_sq(&aa, &a);
        ecc_fe_sub(&b, &x2, &z2);
        ecc_fe_sq(&bb, &b);
        ecc_fe_sub(&diff_e, &aa, &bb);
        ecc_fe_add(&c, &x3, &z3);
        ecc_fe_sub(&d, &x3, &z3);
        ecc_fe_mul(&da, &d, &a);
        ecc_fe_mul(&cb, &c, &b);

        ecc_fe_add(&tmp, &da, &cb);
        ecc_fe_sq(&x3, &tmp);
        ecc_fe_sub(&tmp, &da, &cb);
        ecc_fe_sq(&tmp, &tmp);
        ecc_fe_mul(&z3, &x1, &tmp);

        ecc_fe_mul(&x2, &aa, &bb);
        ecc_fe_mul_a24(&tmp, &diff_e, 121665U);
        ecc_fe_add(&tmp, &aa, &tmp);
        ecc_fe_mul(&z2, &diff_e, &tmp);
    }

    if (swap) {
        ecc_fe_copy(&tmp, &x2);
        ecc_fe_copy(&x2, &x3);
        ecc_fe_copy(&x3, &tmp);
        ecc_fe_copy(&tmp, &z2);
        ecc_fe_copy(&z2, &z3);
        ecc_fe_copy(&z3, &tmp);
    }

    ecc_fe25519_t z2_inv;
    ecc_fe25519_t res;
    ecc_fe_invert(&z2_inv, &z2);
    ecc_fe_mul(&res, &x2, &z2_inv);
    ecc_fe_tobytes(out, &res);

    /* Missing constant-time all-zero shared secret check. */
    return ECC_OK;
}

ecc_status_t ecc_x25519_public_key(uint8_t pub[32], const uint8_t scalar[32]) {
    static const uint8_t BASEPOINT[32] = {9U};
    return ecc_x25519(pub, scalar, BASEPOINT);
}
