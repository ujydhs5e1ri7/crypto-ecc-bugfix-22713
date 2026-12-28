# crypto_ecc_bugfix_22713

B6 Expert Cryptography Library Bug Fixing Harbor Benchmark Task in C11 (`seed=422713`, MIT License).

## Overview

This offline Harbor benchmark evaluates root-cause diagnosis and surgical repair of four coupled elliptic-curve cryptography defects inside a clean-room C11 library (`environment/ecc_core`, zero third-party crypto dependencies):

1. **GF(2^255 - 19) field serialization (`src/fe25519.c`)**: `ecc_fe_tobytes` omits final branchless conditional subtraction of `p = 2^255 - 19`, emitting non-canonical encodings across `[p, 2^255 - 1]`.
2. **X25519 Diffie-Hellman (`src/x25519.c`)**: omits bit-254 clamping and bit-255 u-coordinate masking (RFC 7748 Sec 5), uses secret-dependent `if (swap)` branches in the Montgomery ladder, and fails to reject all-zero shared secrets from low-order inputs with `ECC_ERR_LOW_ORDER`.
3. **Ed25519 signatures (`src/ed25519.c`)**: omits `S < L` canonical check, omits `y < p` and `!(x == 0 && sign == 1)` strict point decoding checks, and omits cofactor-8 small-order torsion rejection for `A` and `R` (RFC 8032).
4. **ECDSA-P256 (`src/ecdsa_p256.c`)**: skips public-key curve validation, uses a biased non-RFC-6979 nonce without rejection sampling, emits and accepts malleable high-S (`s > n/2`) signatures, and omits `r, s in [1, n-1]` and infinity guards.

## Repository Layout

- `task.yaml`, `task.toml`, `instruction.md`: Harbor task metadata and problem specification
- `Dockerfile`, `.dockerignore`: offline `gcc:14-bookworm` + Python 3.12 container with pre-baked permissive wheels (`pytest`, `ruff`) and `clang-format` / `clang-tidy`
- `environment/ecc_core/`: clean-room C11 baseline workspace (`Makefile`, `CMakeLists.txt`, `include/`, `src/`, `test_smoke.c`)
- `solution/`: `solve.sh`, `reference.patch` (10-limb `fe25519` + extended Edwards + Jacobian P-256), `alt_impl.patch` (5-limb `__uint128_t` + projective Edwards + complete projective RCB P-256), and 4 negative control patches (`neg_empty.patch`, `neg_partial_2bug.patch`, `neg_branchy_hack.patch`, `neg_test_tamper.patch`)
- `tests/`: decoupled pytest + C11 ASan/UBSan + `-fanalyzer` suite (`test_harness.py`, `test_fe25519.c`, `test_x25519.c`, `test_ed25519.c`, `test_ecdsa_p256.c`, `test_coupled.c`)
- `rubric/`: executable 4-pillar Rubric + Blocking Criteria grader (`rubric.json`, `blocking_criteria.json`, `checks.py`, `evaluate.py`, `calibrate.py`)
- `trial/`: isolated model trial bundle (`model_run.jsonl`, `candidate.diff`, `grader_output.txt`, `rubric_score.json`)
- `audit/`: `verify_all.sh` and generated Pass-2 offline verification logs, SPDX compliance scan, and `SHA256SUMS`
- `LICENSE`, `LICENSE_AND_PROVENANCE.md`: MIT license, AI training/evaluation grant, and complete SPDX inventory

## Verification

### Lightweight Integrity Check (No Docker Required)

```bash
sha256sum -c audit/SHA256SUMS
```

### Full Offline Docker Verification (AC1-AC4)

```bash
bash audit/verify_all.sh
```
