/* SPDX-License-Identifier: MIT */
/* ECDSA over NIST P-256 (FIPS 186-4 / RFC 6979, Jacobian coordinates). */
#include "ecc_internal.h"

#include <string.h>

typedef struct {
    ecc_u256_t x;
    ecc_u256_t y;
    ecc_u256_t z;
    int inf;
} p256_jac_t;

static void jac_inf(p256_jac_t *p) {
    memset(p, 0, sizeof(*p));
    p->inf = 1;
}

static void jac_affine(p256_jac_t *out, const ecc_u256_t *x,
                       const ecc_u256_t *y) {
    out->x = *x;
    out->y = *y;
    memset(&out->z, 0, sizeof(out->z));
    out->z.w[0] = 1ULL;
    out->inf = 0;
}

static void jac_double(p256_jac_t *r, const p256_jac_t *p) {
    if (p->inf || ecc_u256_is_zero(&p->y)) {
        jac_inf(r);
        return;
    }
    ecc_u256_t w[8];
    ecc_fp256_sq(&w[0], &p->z);             /* delta */
    ecc_fp256_sq(&w[1], &p->y);             /* gamma */
    ecc_fp256_mul(&w[2], &p->x, &w[1]);     /* beta */
    ecc_fp256_sub(&w[4], &p->x, &w[0]);
    ecc_fp256_add(&w[5], &p->x, &w[0]);
    ecc_fp256_mul(&w[3], &w[4], &w[5]);
    ecc_fp256_add(&w[4], &w[3], &w[3]);
    ecc_fp256_add(&w[3], &w[4], &w[3]);     /* alpha = 3*(x^2 - z^4) */

    ecc_fp256_add(&w[4], &w[2], &w[2]);
    ecc_fp256_add(&w[4], &w[4], &w[4]);     /* 4*beta */
    ecc_fp256_add(&w[5], &w[4], &w[4]);     /* 8*beta */
    ecc_fp256_sq(&w[6], &w[3]);
    ecc_fp256_sub(&w[6], &w[6], &w[5]);     /* x3 */

    ecc_fp256_add(&w[7], &p->y, &p->z);
    ecc_fp256_sq(&w[7], &w[7]);
    ecc_fp256_sub(&w[7], &w[7], &w[1]);
    ecc_fp256_sub(&w[7], &w[7], &w[0]);     /* z3 */

    ecc_fp256_sub(&w[4], &w[4], &w[6]);
    ecc_fp256_mul(&w[5], &w[3], &w[4]);
    ecc_fp256_sq(&w[0], &w[1]);
    ecc_fp256_add(&w[0], &w[0], &w[0]);
    ecc_fp256_add(&w[0], &w[0], &w[0]);
    ecc_fp256_add(&w[0], &w[0], &w[0]);     /* 8*gamma^2 */
    ecc_fp256_sub(&r->y, &w[5], &w[0]);
    r->x = w[6];
    r->z = w[7];
    r->inf = 0;
}

static void jac_add(p256_jac_t *r, const p256_jac_t *p, const p256_jac_t *q) {
    if (p->inf) {
        *r = *q;
        return;
    }
    if (q->inf) {
        *r = *p;
        return;
    }
    ecc_u256_t w[10];
    ecc_fp256_sq(&w[0], &p->z);
    ecc_fp256_sq(&w[1], &q->z);
    ecc_fp256_mul(&w[2], &p->x, &w[1]);     /* u1 */
    ecc_fp256_mul(&w[3], &q->x, &w[0]);     /* u2 */
    ecc_fp256_mul(&w[4], &p->y, &q->z);
    ecc_fp256_mul(&w[4], &w[4], &w[1]);     /* s1 */
    ecc_fp256_mul(&w[5], &q->y, &p->z);
    ecc_fp256_mul(&w[5], &w[5], &w[0]);     /* s2 */

    if (ecc_u256_cmp(&w[2], &w[3]) == 0) {
        if (ecc_u256_cmp(&w[4], &w[5]) == 0) {
            jac_double(r, p);
        } else {
            jac_inf(r);
        }
        return;
    }

    ecc_fp256_sub(&w[6], &w[3], &w[2]);     /* h */
    ecc_fp256_sub(&w[7], &w[5], &w[4]);     /* rr */
    ecc_fp256_sq(&w[8], &w[6]);             /* h^2 */
    ecc_fp256_mul(&w[9], &w[8], &w[6]);     /* h^3 */
    ecc_fp256_mul(&w[0], &w[2], &w[8]);     /* v = u1*h^2 */

    ecc_fp256_sq(&w[1], &w[7]);
    ecc_fp256_sub(&w[1], &w[1], &w[9]);
    ecc_fp256_add(&w[2], &w[0], &w[0]);
    ecc_fp256_sub(&w[1], &w[1], &w[2]);     /* x3 */

    ecc_fp256_sub(&w[2], &w[0], &w[1]);
    ecc_fp256_mul(&w[3], &w[7], &w[2]);
    ecc_fp256_mul(&w[2], &w[4], &w[9]);
    ecc_fp256_sub(&r->y, &w[3], &w[2]);

    ecc_fp256_mul(&w[2], &p->z, &q->z);
    ecc_fp256_mul(&r->z, &w[2], &w[6]);
    r->x = w[1];
    r->inf = 0;
}

static void jac_mul(p256_jac_t *r, const ecc_u256_t *k, const p256_jac_t *p) {
    p256_jac_t acc;
    jac_inf(&acc);
    for (int bit = 255; bit >= 0; --bit) {
        jac_double(&acc, &acc);
        if (ecc_u256_get_bit(k, (unsigned int)bit)) {
            jac_add(&acc, &acc, p);
        }
    }
    *r = acc;
}

static int jac_to_affine(ecc_u256_t *x, ecc_u256_t *y, const p256_jac_t *p) {
    if (p->inf || ecc_u256_is_zero(&p->z)) {
        memset(x, 0, sizeof(*x));
        memset(y, 0, sizeof(*y));
        return 0;
    }
    ecc_u256_t zi;
    ecc_u256_t zi2;
    ecc_u256_t zi3;
    ecc_fp256_inv(&zi, &p->z);
    ecc_fp256_sq(&zi2, &zi);
    ecc_fp256_mul(&zi3, &zi2, &zi);
    ecc_fp256_mul(x, &p->x, &zi2);
    ecc_fp256_mul(y, &p->y, &zi3);
    return 1;
}

ecc_status_t ecc_p256_public_key(uint8_t pub[64], const uint8_t priv[32]) {
    if (pub == NULL || priv == NULL) {
        return ECC_ERR_INVALID_ARG;
    }
    ecc_u256_t d;
    ecc_u256_from_be(&d, priv);
    if (ecc_u256_is_zero(&d) || ecc_u256_cmp(&d, &ECC_P256_N) >= 0) {
        return ECC_ERR_INVALID_ARG;
    }
    p256_jac_t g;
    p256_jac_t q;
    jac_affine(&g, &ECC_P256_GX, &ECC_P256_GY);
    jac_mul(&q, &d, &g);
    ecc_u256_t qx;
    ecc_u256_t qy;
    if (!jac_to_affine(&qx, &qy, &q)) {
        return ECC_ERR_INVALID_POINT;
    }
    ecc_u256_to_be(pub, &qx);
    ecc_u256_to_be(pub + 32, &qy);
    return ECC_OK;
}

ecc_status_t ecc_p256_validate_public_key(const uint8_t pub[64]) {
    if (pub == NULL) {
        return ECC_ERR_INVALID_ARG;
    }
    /* Defect 4: skips bounds, infinity, and y^2 == x^3 - 3x + b checks. */
    return ECC_OK;
}

ecc_status_t ecc_p256_sign_digest(uint8_t sig[64], const uint8_t priv[32],
                                  const uint8_t digest[32]) {
    if (sig == NULL || priv == NULL || digest == NULL) {
        return ECC_ERR_INVALID_ARG;
    }
    ecc_u256_t d;
    ecc_u256_t z;
    ecc_u256_from_be(&d, priv);
    ecc_u256_from_be(&z, digest);
    if (ecc_u256_is_zero(&d) || ecc_u256_cmp(&d, &ECC_P256_N) >= 0) {
        return ECC_ERR_INVALID_ARG;
    }
    ecc_fn256_reduce(&z, &z);

    /* Defect 4: biased mod-n nonce instead of RFC 6979 HMAC-SHA256. */
    uint8_t k_buf[32];
    ecc_sha256_ctx_t ctx;
    ecc_sha256_init(&ctx);
    ecc_sha256_update(&ctx, priv, 32U);
    ecc_sha256_update(&ctx, digest, 32U);
    ecc_sha256_final(&ctx, k_buf);
    ecc_u256_t k;
    ecc_u256_from_be(&k, k_buf);
    ecc_fn256_reduce(&k, &k);
    if (ecc_u256_is_zero(&k)) {
        k.w[0] = 1ULL;
    }

    p256_jac_t g;
    p256_jac_t r_pt;
    jac_affine(&g, &ECC_P256_GX, &ECC_P256_GY);
    jac_mul(&r_pt, &k, &g);

    ecc_u256_t rx;
    ecc_u256_t ry;
    ecc_u256_t r;
    (void)jac_to_affine(&rx, &ry, &r_pt);
    ecc_fn256_reduce(&r, &rx);

    ecc_u256_t ki;
    ecc_u256_t rd;
    ecc_u256_t s;
    ecc_fn256_inv(&ki, &k);
    ecc_fn256_mul(&rd, &r, &d);
    ecc_fn256_add(&rd, &z, &rd);
    ecc_fn256_mul(&s, &ki, &rd);

    /* Defect 4: emits high-S (s > n/2) without canonical normalization. */
    ecc_u256_to_be(sig, &r);
    ecc_u256_to_be(sig + 32, &s);
    return ECC_OK;
}

ecc_status_t ecc_p256_sign(uint8_t sig[64], const uint8_t priv[32],
                           const uint8_t *msg, size_t msg_len) {
    if (sig == NULL || priv == NULL || (msg == NULL && msg_len > 0U)) {
        return ECC_ERR_INVALID_ARG;
    }
    uint8_t digest[32];
    ecc_sha256(digest, msg, msg_len);
    return ecc_p256_sign_digest(sig, priv, digest);
}

ecc_status_t ecc_p256_verify_digest(const uint8_t pub[64],
                                    const uint8_t digest[32],
                                    const uint8_t sig[64]) {
    if (pub == NULL || digest == NULL || sig == NULL) {
        return ECC_ERR_INVALID_ARG;
    }
    /* Defect 4: skips curve validation and r, s in [1, n-1] / low-S guards. */
    ecc_u256_t qx;
    ecc_u256_t qy;
    ecc_u256_t z;
    ecc_u256_t r;
    ecc_u256_t s;
    ecc_u256_from_be(&qx, pub);
    ecc_u256_from_be(&qy, pub + 32);
    ecc_u256_from_be(&z, digest);
    ecc_u256_from_be(&r, sig);
    ecc_u256_from_be(&s, sig + 32);
    ecc_fn256_reduce(&z, &z);

    ecc_u256_t w;
    ecc_u256_t u1;
    ecc_u256_t u2;
    ecc_fn256_inv(&w, &s);
    ecc_fn256_mul(&u1, &z, &w);
    ecc_fn256_mul(&u2, &r, &w);

    p256_jac_t g;
    p256_jac_t q;
    p256_jac_t p1;
    p256_jac_t p2;
    p256_jac_t sum;
    jac_affine(&g, &ECC_P256_GX, &ECC_P256_GY);
    jac_affine(&q, &qx, &qy);
    jac_mul(&p1, &u1, &g);
    jac_mul(&p2, &u2, &q);
    jac_add(&sum, &p1, &p2);

    ecc_u256_t vx;
    ecc_u256_t vy;
    (void)jac_to_affine(&vx, &vy, &sum);
    ecc_fn256_reduce(&vx, &vx);

    uint8_t vx_be[32];
    uint8_t r_be[32];
    ecc_u256_to_be(vx_be, &vx);
    ecc_u256_to_be(r_be, &r);
    return ecc_ct_memeq(vx_be, r_be, 32U) ? ECC_OK : ECC_ERR_VERIFY_FAILED;
}

ecc_status_t ecc_p256_verify(const uint8_t pub[64], const uint8_t *msg,
                             size_t msg_len, const uint8_t sig[64]) {
    if (pub == NULL || sig == NULL || (msg == NULL && msg_len > 0U)) {
        return ECC_ERR_INVALID_ARG;
    }
    uint8_t digest[32];
    ecc_sha256(digest, msg, msg_len);
    return ecc_p256_verify_digest(pub, digest, sig);
}
