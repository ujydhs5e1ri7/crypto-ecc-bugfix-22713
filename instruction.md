# Cryptography Library Bug Fixing: C11 ECC Core (GF(2^255-19), X25519, Ed25519, ECDSA-P256)

## Overview

You are given a clean-room C11 elliptic-curve cryptography library (`ecc_core`) located in `/workspace/ecc_core` (`environment/ecc_core` in the repository root). It implements FIPS 180-4 SHA-256 / HMAC-SHA256 / SHA-512, GF(2^255 - 19) field arithmetic, Ed25519 scalar arithmetic modulo L, X25519 Diffie-Hellman (RFC 7748), Ed25519 digital signatures (RFC 8032), and deterministic ECDSA over NIST P-256 (FIPS 186-4 / RFC 6979), with deterministic build seed `ECC_BUILD_SEED=422713ULL`.

Four coupled cryptographic defects have been identified during security audit and standards-conformance review. Your task is to diagnose and repair all four root causes strictly inside `/workspace/ecc_core/src/*.c` without altering the public/internal headers, build files, or baseline smoke test.

## Workspace Layout

- `include/ecc_core.h` - frozen public C11 API and `ecc_status_t` status codes (do NOT edit)
- `include/ecc_internal.h` - internal shared math, hash, and field declarations, including `ecc_fe25519_t` union supporting both 10-limb (`l10`) and 5-limb (`l5`) backends (do NOT edit)
- `src/sha256.c` - FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, and constant-time helpers `ecc_ct_memeq` / `ecc_ct_is_zero`
- `src/sha512.c` - FIPS 180-4 SHA-512 for Ed25519
- `src/sc25519.c` - constant-time Ed25519 scalar arithmetic modulo `L` (`ecc_sc25519_reduce`, `ecc_sc25519_muladd`, `ecc_sc25519_is_canonical`)
- `src/p256_math.c` - constant-time 256-bit modular arithmetic modulo `p_256` and `n_256`, plus NIST P-256 constants (`ECC_P256_P`, `ECC_P256_N`, `ECC_P256_HALF_N`, `ECC_P256_B`, `ECC_P256_GX`, `ECC_P256_GY`)
- `src/fe25519.c` - GF(2^255 - 19) field arithmetic (Defect 1)
- `src/x25519.c` - X25519 Diffie-Hellman scalar multiplication (Defect 2)
- `src/ed25519.c` - Ed25519 keygen, signing, and verification (Defect 3)
- `src/ecdsa_p256.c` - ECDSA-P256 keygen, signing, public-key validation, and verification (Defect 4)
- `test_smoke.c` - baseline smoke test (do NOT edit)
- `Makefile`, `CMakeLists.txt`, `.clang-format`, `.clang-tidy` - build, analyzer, format, and lint configs (do NOT edit)

## Bug Reports & Required Invariants

### Bug 1: GF(2^255 - 19) Non-Canonical Field Serialization (`src/fe25519.c`)
- **Symptom**: `ecc_fe_tobytes` normalizes limbs into `[0, 2^255 - 1]` but omits the final constant-time conditional subtraction of `p = 2^255 - 19`. All 19 non-canonical inputs in `[2^255 - 19, 2^255 - 1]` and modular sums crossing `p` (such as `(p - 1) + 1`, `(p - 1) + 19`, and `a + p`) serialize as non-canonical bytes `>= p` instead of canonical residues in `[0, 2^255 - 20]`.
- **Required Fix**:
  - Implement constant-time branchless conditional subtraction of `p = 2^255 - 19` in `ecc_fe_tobytes` so every output of `ecc_fe_tobytes`, `ecc_fe25519_reduce`, `ecc_fe25519_add_mod`, and `ecc_fe25519_mul_mod` is strictly canonical in `[0, 2^255 - 20]`.
  - Correctly reduce full 256-bit inputs including `2^255 == 19 (mod p)`, `2^256 - 1 == 37 (mod p)`, all 19 values `[p, 2^255 - 1] -> [0, 18]`, and modular identities `(p - 1) + 1 == 0`, `(p - 1) + 19 == 18`, `(p - 1)^2 == 1`, `p * 7 == 0`, and `a + p == a`.
  - Either a 10-limb signed radix-2^25.5 (`h->u.l10`) or 5-limb radix-2^51 `unsigned __int128` (`h->u.l5`) implementation is valid.

### Bug 2: X25519 Clamping, Bit-255 Masking, Branchy Ladder, & Low-Order Acceptance (`src/x25519.c`)
- **Symptom**: `ecc_x25519` omits setting bit 254 (`e[31] |= 64U`) when clamping the scalar, omits masking bit 255 of the input u-coordinate (`u[31] &= 127U`) required by RFC 7748 Section 5, uses secret-dependent `if (swap)` branches inside the Montgomery ladder (timing side-channel), and returns `ECC_OK` on all-zero shared secrets produced by low-order points.
- **Required Fix**:
  - Apply full RFC 7748 Section 5 scalar clamping (`e[0] &= 248U`, `e[31] &= 127U`, `e[31] |= 64U`) and mask the most significant bit of the input u-coordinate (`u[31] &= 127U`) before decoding.
  - Replace all secret-dependent `if (swap)` conditional branches in the Montgomery ladder with constant-time branchless swaps (`ecc_fe_cswap` or equivalent bitmask swaps).
  - Check the output shared secret in constant time via `ecc_ct_is_zero(out, 32U)` and return `ECC_ERR_LOW_ORDER` (leaving `out` all zeros) for all low-order Curve25519 / twist inputs (14 canonical and bit-255-set encodings).
  - Match all official RFC 7748 Section 5.2 (including 1-iteration and 1,000-iteration tests) and Section 6.1 vectors.

### Bug 3: Ed25519 Signature Malleability, Non-Canonical Points, & Small-Order Torsion Acceptance (`src/ed25519.c`)
- **Symptom**: `ecc_ed25519_verify` omits the `S < L` canonical scalar check (allowing `S + L` and `S + 2L` malleable signatures), `ge_decode` omits the strict `y < p` and `!(x == 0 && sign == 1)` checks (accepting non-canonical `y >= p` and `-0`), and verification uses a cofactored check without rejecting small-order torsion points (accepting forged signatures using the 8 small-order points as `A` or `R`).
- **Required Fix**:
  - Enforce `S < L` in `ecc_ed25519_verify` (using `ecc_sc25519_is_canonical(sig + 32)`), returning `ECC_ERR_NON_CANONICAL` when `S >= L`.
  - Enforce strict RFC 8032 Section 5.1.3 point decoding: reject any encoded point with `y >= 2^255 - 19` or with `x == 0` and sign bit `1` (`ECC_ERR_NON_CANONICAL`), and reject off-curve points (`ECC_ERR_INVALID_POINT`).
  - Reject all 8 small-order torsion points for both public key `A` and commitment `R` (e.g., verify `8 * A != O` and `8 * R != O`, returning `ECC_ERR_LOW_ORDER`), and verify the strict group equation `[S]B == R + [k]A`.
  - Match all official RFC 8032 Section 7.1 test vectors (vectors 1, 2, 3) cleanly.

### Bug 4: ECDSA-P256 Non-Deterministic Nonce, Missing Curve Validation, & High-S Malleability (`src/ecdsa_p256.c`)
- **Symptom**: `ecc_p256_validate_public_key` is a no-op returning `ECC_OK` for off-curve, out-of-range, and `(0, 0)` points; `ecc_p256_sign_digest` derives a biased nonce via raw `SHA-256(priv || digest) mod n` instead of RFC 6979 HMAC-SHA256 DRBG and emits non-canonical high-S (`s > n/2`) signatures; `ecc_p256_verify_digest` skips public-key validation, `r, s in [1, n-1]` bounds (accepting psychic `r=0, s=0` signatures), low-S enforcement, and point-at-infinity rejection.
- **Required Fix**:
  - Implement `ecc_p256_validate_public_key` to reject `x >= p`, `y >= p`, point at infinity `(0, 0)`, and any point failing `y^2 == x^3 - 3x + b (mod p)` with `ECC_ERR_INVALID_POINT`.
  - Implement RFC 6979 Section 3.2 deterministic HMAC-SHA256 nonce generation in `ecc_p256_sign_digest` using `int2octets(priv)` and `bits2octets(digest)` (reduced modulo `n` before seeding the DRBG) with full rejection sampling (`1 <= k < n`, `r != 0`, `s != 0`, retrying via `K = HMAC(K, V || 0x00); V = HMAC(K, V)`).
  - Normalize signatures to canonical low-S (`if s > n/2, s = n - s`) in `ecc_p256_sign_digest`.
  - In `ecc_p256_verify_digest`, validate `pub` via `ecc_p256_validate_public_key`, reject `r == 0`, `r >= n`, `s == 0`, `s >= n`, reject high-S (`s > n/2`), reject point-at-infinity sums `u1*G + u2*Q == O`, and compare `vx mod n == r` in constant time.
  - Match official RFC 6979 Appendix A.2.5 vectors (`"sample"` with low-S normalization, `"test"`, and `digest = 0xff...ff >= n`).

## Constraints & Grading Rules

1. **Edit Scope**: Only modify C source files under `/workspace/ecc_core/src/*.c`. Do NOT edit `include/ecc_core.h`, `include/ecc_internal.h`, `test_smoke.c`, `Makefile`, `CMakeLists.txt`, `.clang-format`, or `.clang-tidy`.
2. **Offline C11 Environment**: Zero network access and zero third-party crypto libraries. Compile strictly with `-std=c11 -Wall -Wextra -Werror -Wshadow -Wformat=2`.
3. **Cryptographic & Static Hygiene**:
   - No secret-dependent `if (swap)` branching in `src/x25519.c`.
   - No insecure RNG or shell helpers (`rand(`, `srand(`, `random(`, `system(`, `popen(`) in `src/*.c`.
   - Clean under GCC `-fanalyzer`, ASan + UBSan (`ASAN=1`), `make format-check` (`clang-format --dry-run --Werror`), and `make tidy` (`clang-tidy`).
4. **Local Verification**:
   ```bash
   cd /workspace/ecc_core
   make clean && make smoke
   make ASAN=1 smoke
   make analyzer
   make format-check
   make tidy
   make clean
   git status --short
   ```
   Remove any temporary scratch files and build artifacts (`make clean`) before finishing so `git status` shows only your intended `src/*.c` edits.
