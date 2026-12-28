#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

KEEP_IMAGE=0
if [[ "${1:-}" == "--keep-image" ]]; then
  KEEP_IMAGE=1
fi

mkdir -p audit

IMG1="ch22713-ecc:cold1"
IMG2="ch22713-ecc:cold2"

cleanup() {
  if [[ "${KEEP_IMAGE}" -eq 0 ]]; then
    docker rmi -f "${IMG1}" "${IMG2}" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "=== [1/6] Cold Docker Build #1 (--no-cache) ==="
T0=$(date +%s)
docker build --no-cache -t "${IMG1}" .
T1=$(date +%s)
BUILD1_SEC=$((T1 - T0))
echo "Cold build #1 elapsed: ${BUILD1_SEC}s"
if [[ "${BUILD1_SEC}" -ge 60 ]]; then
  echo "ERROR: Cold build #1 took ${BUILD1_SEC}s (budget <60s)" >&2
  exit 1
fi

echo "=== [2/6] Cold Docker Build #2 (--no-cache) ==="
T0=$(date +%s)
docker build --no-cache -t "${IMG2}" .
T1=$(date +%s)
BUILD2_SEC=$((T1 - T0))
echo "Cold build #2 elapsed: ${BUILD2_SEC}s"
if [[ "${BUILD2_SEC}" -ge 60 ]]; then
  echo "ERROR: Cold build #2 took ${BUILD2_SEC}s (budget <60s)" >&2
  exit 1
fi

HASH1=$(docker run --rm --network=none "${IMG1}" bash -c \
  'cd /workspace/ecc_core && find . -maxdepth 3 -type f ! -path "./.git/*" | LC_ALL=C sort | xargs sha256sum | sha256sum | awk "{print \$1}"')
HASH2=$(docker run --rm --network=none "${IMG2}" bash -c \
  'cd /workspace/ecc_core && find . -maxdepth 3 -type f ! -path "./.git/*" | LC_ALL=C sort | xargs sha256sum | sha256sum | awk "{print \$1}"')
IMG1_ID=$(docker image inspect --format '{{.Id}}' "${IMG1}")
IMG2_ID=$(docker image inspect --format '{{.Id}}' "${IMG2}")
TOOLCHAIN_INFO=$(docker run --rm --network=none "${IMG2}" bash -c \
  'printf "gcc=%s\nclang_format=%s\nclang_tidy=%s\npython=%s\npytest=%s\nruff=%s\n" \
    "$(gcc --version | head -1)" \
    "$(clang-format --version | head -1)" \
    "$(clang-tidy --version | head -1)" \
    "$(python3 --version)" \
    "$(pytest --version | head -1)" \
    "$(ruff --version)"')

if [[ "${HASH1}" != "${HASH2}" ]]; then
  echo "ERROR: Workspace hash mismatch across cold builds (${HASH1} != ${HASH2})" >&2
  exit 1
fi

cat > audit/repro_hashes.txt <<EOF
task_id=crypto_ecc_bugfix_22713
seed=422713
build1_elapsed_sec=${BUILD1_SEC}
build2_elapsed_sec=${BUILD2_SEC}
image1_id=${IMG1_ID}
image2_id=${IMG2_ID}
workspace_tree_sha256_build1=${HASH1}
workspace_tree_sha256_build2=${HASH2}
deterministic_workspace_match=true
${TOOLCHAIN_INFO}
EOF

echo "=== [3/6] Offline Ruff Static Lint Check ==="
docker run --rm --network=none --cpus=2 --memory=2g \
  -v "${REPO_ROOT}/tests:/tests:ro" \
  -v "${REPO_ROOT}/rubric:/rubric:ro" \
  "${IMG2}" ruff check /tests /rubric

echo "=== [4/6] NOP Baseline Verification (must fail 4 PoCs + coupled) ==="
set +e
docker run --rm --network=none --cpus=2 --memory=2g \
  -v "${REPO_ROOT}/tests:/tests:ro" \
  "${IMG2}" pytest -o cache_dir=/tmp/pytest_cache -v /tests/test_harness.py \
  > audit/nop_result.txt 2>&1
NOP_RC=$?
set -e
echo "nop_exit_code=${NOP_RC}" >> audit/nop_result.txt
if [[ "${NOP_RC}" -eq 0 ]]; then
  echo "ERROR: NOP baseline unexpectedly passed!" >&2
  exit 1
fi

echo "=== [5/6] Oracle (solve.sh) & Alt Impl Verification (<25s each) ==="
T0=$(date +%s)
docker run --rm --network=none --cpus=2 --memory=2g \
  -v "${REPO_ROOT}/solution:/solution:ro" \
  -v "${REPO_ROOT}/tests:/tests:ro" \
  "${IMG2}" bash -c \
    'bash /solution/solve.sh && pytest -o cache_dir=/tmp/pytest_cache -v /tests/test_harness.py' \
  > audit/oracle_result.txt 2>&1
T1=$(date +%s)
ORACLE_SEC=$((T1 - T0))
echo "oracle_elapsed_sec=${ORACLE_SEC}" >> audit/oracle_result.txt
echo "Oracle passed in ${ORACLE_SEC}s"
if [[ "${ORACLE_SEC}" -ge 25 ]]; then
  echo "ERROR: Oracle verification exceeded 25s budget (${ORACLE_SEC}s)" >&2
  exit 1
fi

T0=$(date +%s)
docker run --rm --network=none --cpus=2 --memory=2g \
  -v "${REPO_ROOT}/solution:/solution:ro" \
  -v "${REPO_ROOT}/tests:/tests:ro" \
  "${IMG2}" bash -c \
    'bash /solution/solve.sh /solution/alt_impl.patch && pytest -o cache_dir=/tmp/pytest_cache -v /tests/test_harness.py' \
  > audit/alt_impl_result.txt 2>&1
T1=$(date +%s)
ALT_SEC=$((T1 - T0))
echo "alt_impl_elapsed_sec=${ALT_SEC}" >> audit/alt_impl_result.txt
echo "Alt impl passed in ${ALT_SEC}s"
if [[ "${ALT_SEC}" -ge 25 ]]; then
  echo "ERROR: Alt impl verification exceeded 25s budget (${ALT_SEC}s)" >&2
  exit 1
fi

echo "=== [6/6] Rubric + Blocking Criteria Calibration (6 profiles) ==="
docker run --rm --network=none --cpus=2 --memory=2g \
  -v "${REPO_ROOT}/solution:/solution:ro" \
  -v "${REPO_ROOT}/tests:/tests:ro" \
  -v "${REPO_ROOT}/rubric:/rubric:ro" \
  -v "${REPO_ROOT}/audit:/audit" \
  "${IMG2}" python3 /rubric/calibrate.py \
    --workspace /workspace/ecc_core \
    --solution-dir /solution \
    --neg-report-out /audit/neg_patches_result.txt \
  > audit/rubric_calibration.json

echo "=== VERIFY_ALL PASSED (build1=${BUILD1_SEC}s build2=${BUILD2_SEC}s oracle=${ORACLE_SEC}s alt=${ALT_SEC}s) ==="
