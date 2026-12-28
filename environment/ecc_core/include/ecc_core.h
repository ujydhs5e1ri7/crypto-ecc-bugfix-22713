/* SPDX-License-Identifier: MIT */
/* Clean-room C11 elliptic-curve cryptography library public API. */
#ifndef ECC_CORE_H
#define ECC_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifndef ECC_BUILD_SEED
#define ECC_BUILD_SEED 422713ULL
#endif

#define ECC_SHA256_DIGEST_SIZE 32U
#define ECC_SHA512_DIGEST_SIZE 64U
#define ECC_X25519_KEY_SIZE 32U
#define ECC_ED25519_KEY_SIZE 32U
#define ECC_ED25519_SIG_SIZE 64U
#define ECC_P256_SCALAR_SIZE 32U
#define ECC_P256_PUBKEY_SIZE 64U
#define ECC_P256_SIG_SIZE 64U

typedef enum {
    ECC_OK = 0,
    ECC_ERR_INVALID_ARG = -1,
    ECC_ERR_LOW_ORDER = -2,
    ECC_ERR_NON_CANONICAL = -3,
    ECC_ERR_INVALID_POINT = -4,
    ECC_ERR_VERIFY_FAILED = -5
} ecc_status_t;

/* Constant-time byte utilities. */
int ecc_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len);
int ecc_ct_is_zero(const uint8_t *buf, size_t len);

/* Cryptographic hash and MAC primitives (FIPS 180-4 / RFC 2104). */
void ecc_sha256(uint8_t out[32], const uint8_t *data, size_t len);
void ecc_hmac_sha256(uint8_t out[32], const uint8_t *key, size_t key_len,
                     const uint8_t *data, size_t data_len);
void ecc_sha512(uint8_t out[64], const uint8_t *data, size_t len);

/* GF(2^255 - 19) canonical field operations (32-byte little-endian). */
ecc_status_t ecc_fe25519_reduce(uint8_t out[32], const uint8_t in[32]);
ecc_status_t ecc_fe25519_add_mod(uint8_t out[32], const uint8_t a[32],
                                 const uint8_t b[32]);
ecc_status_t ecc_fe25519_mul_mod(uint8_t out[32], const uint8_t a[32],
                                 const uint8_t b[32]);

/* X25519 Diffie-Hellman (RFC 7748). */
ecc_status_t ecc_x25519(uint8_t out[32], const uint8_t scalar[32],
                        const uint8_t u_coord[32]);
ecc_status_t ecc_x25519_public_key(uint8_t pub[32], const uint8_t scalar[32]);

/* Ed25519 digital signatures (RFC 8032, strict canonical decoding). */
ecc_status_t ecc_ed25519_public_key(uint8_t pub[32], const uint8_t seed[32]);
ecc_status_t ecc_ed25519_sign(uint8_t sig[64], const uint8_t seed[32],
                              const uint8_t *msg, size_t msg_len);
ecc_status_t ecc_ed25519_verify(const uint8_t pub[32], const uint8_t *msg,
                                size_t msg_len, const uint8_t sig[64]);

/* ECDSA over NIST P-256 (FIPS 186-4 / RFC 6979 deterministic low-S). */
ecc_status_t ecc_p256_public_key(uint8_t pub[64], const uint8_t priv[32]);
ecc_status_t ecc_p256_validate_public_key(const uint8_t pub[64]);
ecc_status_t ecc_p256_sign(uint8_t sig[64], const uint8_t priv[32],
                           const uint8_t *msg, size_t msg_len);
ecc_status_t ecc_p256_sign_digest(uint8_t sig[64], const uint8_t priv[32],
                                  const uint8_t digest[32]);
ecc_status_t ecc_p256_verify(const uint8_t pub[64], const uint8_t *msg,
                             size_t msg_len, const uint8_t sig[64]);
ecc_status_t ecc_p256_verify_digest(const uint8_t pub[64],
                                    const uint8_t digest[32],
                                    const uint8_t sig[64]);

#endif /* ECC_CORE_H */
