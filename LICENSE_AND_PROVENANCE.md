# License and Provenance Statement

## Task Identification

| Field | Value |
| --- | --- |
| Task ID | `crypto_ecc_bugfix_22713` |
| Track / Category | `B6 Cryptography Library Bug Fixing (Expert)` |
| Repository | `crypto_ecc_bugfix_22713` |
| Delivery Date (UTC) | `2026-12-28` |
| Contributor | `CairnBuild <cairnbuild@users.noreply.local>` |
| Deterministic Seed | `422713` |

## Originality and Provenance

All task specifications, clean-room C11 elliptic-curve cryptography modules (`environment/ecc_core/`), reference and alternative solution patches (`solution/reference.patch`, `solution/alt_impl.patch`, `solution/solve.sh`), negative control patches, C11 and pytest verification suites (`tests/`), executable 4-pillar rubric and blocking criteria graders (`rubric/`), isolated model trial artifacts (`trial/`), and audit scripts (`audit/verify_all.sh`) in this repository were authored clean-room by the contributor specifically for this delivery.

This delivery was not created by stripping code from OpenSSL, BoringSSL, libsodium, TweetNaCl, or any third-party cryptographic codebase, nor by re-packaging confidential employer, client, or proprietary source code. All public standards test vectors are well-known published RFC test vectors (FIPS 180-4, RFC 7748, RFC 8032, RFC 6979), and all additional fuzzing and coupled handshake keys are purely synthetic and deterministically generated via `SplitMix64` (`ECC_BUILD_SEED=422713ULL`). Zero real production cryptographic keys, certificates, credentials, or personal data are included.

## License Grant and AI Training / Evaluation Rights

All original materials in this repository are licensed under the MIT License (full text below and in `LICENSE`).

In addition to the permissions in the MIT License, the contributor grants the commissioning party, the platform, and their designated licensees a perpetual, irrevocable, worldwide, non-exclusive, royalty-free, transferable, and sublicensable license to use, copy, store, distribute, publicly display, modify, adapt, translate, reformat, and create derivative works from all original materials in this repository for:

- Training, pre-training, post-training, fine-tuning, reinforcement learning, and distillation of artificial intelligence and machine learning models.
- Automated and human benchmark evaluation, scoring, calibration, and safety or integrity auditing.
- Redaction, re-packaging, synthetic augmentation, and incorporation into internal or commercial benchmark datasets.

## Data Hygiene and Compliance Attestation

Before delivery, the repository was scanned with automated SPDX license policy, sensitive token regex, and PII checks (`audit/compliance_scan.txt` and `audit/spdx_inventory.json`). The contributor attests that this repository contains:

- No real production data, customer records, live certificates, or internal corporate logs.
- No live auth tokens, API keys, cloud access keys, GitHub personal access tokens, or production secret keys.
- No real personal identifying information (including real phone numbers, national ID numbers, physical addresses, or private emails).
- No unauthorized third-party proprietary code, paid assets without redistribution rights, or copyleft application, test, or lint libraries (zero GPL, AGPL, SSPL, weak-copyleft, or unknown licenses).

## Third-Party Dependencies and Assets

The C11 library (`environment/ecc_core/`) uses zero external third-party C libraries (100% ISO C11 standard headers). All offline Python wheels used by the grading harness are permissive and documented below. See `audit/spdx_inventory.json` for the machine-readable SPDX inventory.

| Component | Version | Ecosystem | SPDX License | Source URL | Usage Scope |
| --- | --- | --- | --- | --- | --- |
| `ecc_core` | `c11` | C11 (clean-room) | `MIT` | Original clean-room library | Task workspace under `environment/ecc_core` |
| `pytest` | `8.3.4` | Python (offline wheel) | `MIT` | `https://github.com/pytest-dev/pytest` | Offline test runner for `tests/test_harness.py` |
| `ruff` | `0.8.4` | Python (offline wheel) | `MIT` | `https://github.com/astral-sh/ruff` | Offline static linter for Python tests and rubric |
| `pluggy` | `1.7.0` | Python (offline wheel) | `MIT` | `https://github.com/pytest-dev/pluggy` | Transitive dependency of `pytest` |
| `iniconfig` | `2.3.1` | Python (offline wheel) | `MIT` | `https://github.com/pytest-dev/iniconfig` | Transitive dependency of `pytest` |
| `packaging` | `26.4` | Python (offline wheel) | `Apache-2.0 OR BSD-2-Clause` | `https://github.com/pypa/packaging` | Transitive dependency of `pytest` |
| `clang-format` / `clang-tidy` | `14.0.6` | Container toolchain | `Apache-2.0 WITH LLVM-exception` | `https://llvm.org/` | Offline C11 style and static analysis gates |

Base container images used during Docker build:
- `gcc:14-bookworm` (GCC 14 toolchain with `-fanalyzer`, ASan, and UBSan).
- `python:3.12-slim-bookworm` (Python 3.12 runtime under `PSF-2.0`).

## Verification Artifacts

- `audit/repro_hashes.txt`: 2x cold `docker build --no-cache` build timings, image IDs, and deterministic workspace SHA-256 digests.
- `audit/nop_result.txt`: offline pytest output verifying baseline fails all 4 ECC bug PoCs and coupled handshake while passing baseline smoke + `-fanalyzer`.
- `audit/oracle_result.txt`: offline `solve.sh` + pytest output verifying `reference.patch` passes 6/6 suites under ASan/UBSan + `-fanalyzer` in under 25s.
- `audit/alt_impl_result.txt`: offline verification of the second distinct implementation (`solution/alt_impl.patch`).
- `audit/rubric_calibration.json` and `audit/neg_patches_result.txt`: 6-profile calibration of `rubric/evaluate.py` across oracle, alt_impl, and 4 negative controls (`neg_empty`, `neg_partial_2bug`, `neg_branchy_hack`, `neg_test_tamper`).
- `trial/`: isolated model trial bundle (`model_run.jsonl`, `candidate.diff`, `grader_output.txt`, `rubric_score.json`).
- `audit/compliance_scan.txt` and `audit/spdx_inventory.json`: automated SPDX license, sensitive token, and PII compliance reports.
- `audit/SHA256SUMS`: deterministic SHA-256 integrity manifest covering repository files.

## MIT License

Copyright (c) 2026 CairnBuild

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
