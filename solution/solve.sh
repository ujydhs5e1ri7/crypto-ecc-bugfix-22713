#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PATCH_FILE="${1:-${SCRIPT_DIR}/reference.patch}"
WORKSPACE="${ECC_WORKSPACE:-/workspace/ecc_core}"

if [[ ! -f "${PATCH_FILE}" ]]; then
  echo "Patch file not found: ${PATCH_FILE}" >&2
  exit 1
fi

cd "${WORKSPACE}"

if [[ -s "${PATCH_FILE}" ]]; then
  if git apply --check "${PATCH_FILE}" 2>/dev/null; then
    git apply "${PATCH_FILE}"
  elif git apply --reverse --check "${PATCH_FILE}" 2>/dev/null; then
    echo "Patch already applied: ${PATCH_FILE}"
  else
    echo "Failed to apply patch cleanly: ${PATCH_FILE}" >&2
    exit 1
  fi
fi

make clean
make -j2 smoke
make format-check
make tidy
make clean
