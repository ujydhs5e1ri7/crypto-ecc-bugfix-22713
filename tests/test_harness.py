# SPDX-License-Identifier: MIT
"""Pytest harness compiling and executing C11 ECC suites under ASan/UBSan + -fanalyzer."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

import pytest

TESTS_DIR = Path(__file__).resolve().parent
DEFAULT_WS = Path(os.environ.get("ECC_WORKSPACE", "/workspace/ecc_core"))

CORE_SRCS = [
    "src/sha256.c",
    "src/sha512.c",
    "src/fe25519.c",
    "src/sc25519.c",
    "src/x25519.c",
    "src/ed25519.c",
    "src/p256_math.c",
    "src/ecdsa_p256.c",
]

BASE_FLAGS = [
    "-std=c11",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-Wshadow",
    "-Wformat=2",
    "-DECC_BUILD_SEED=422713ULL",
    "-O2",
]

ASAN_FLAGS = [
    *BASE_FLAGS,
    "-g",
    "-fsanitize=address,undefined",
    "-fno-omit-frame-pointer",
]


def _workspace() -> Path:
    return Path(os.environ.get("ECC_WORKSPACE", str(DEFAULT_WS))).resolve()


def _run(cmd: list[str], cwd: Path, timeout: int = 25) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def build_asan_library(ws: Path, out_dir: Path) -> tuple[Path | None, str]:
    """Compile libecc_core.a once under ASan/UBSan across up to 2 worker threads."""
    inc_flag = f"-I{ws / 'include'}"

    def _compile_one(rel: str) -> tuple[str, Path, subprocess.CompletedProcess[str]]:
        obj = out_dir / f"{Path(rel).stem}.o"
        cmd = ["gcc", *ASAN_FLAGS, inc_flag, "-c", str(ws / rel), "-o", str(obj)]
        return rel, obj, _run(cmd, cwd=ws, timeout=20)

    objs: list[Path] = []
    with ThreadPoolExecutor(max_workers=2) as pool:
        for rel, obj, res in pool.map(_compile_one, CORE_SRCS):
            if res.returncode != 0:
                return None, f"BUILD_FAIL ({rel}):\n{res.stderr}"
            objs.append(obj)

    lib_path = out_dir / "libecc_core.a"
    ar_res = _run(["ar", "rcs", str(lib_path), *[str(o) for o in objs]], cwd=ws, timeout=15)
    if ar_res.returncode != 0:
        return None, f"AR_FAIL:\n{ar_res.stderr}"
    return lib_path, ""


def compile_and_run_suite(
    test_c: Path, ws: Path, lib_path: Path | None, build_err: str, timeout: int = 20
) -> tuple[int, str, str]:
    if lib_path is None:
        return 1, "", build_err
    with tempfile.TemporaryDirectory(prefix="ecc_suite_") as td:
        out_bin = Path(td) / test_c.stem
        cmd = [
            "gcc",
            *ASAN_FLAGS,
            f"-I{ws / 'include'}",
            str(test_c),
            str(lib_path),
            "-o",
            str(out_bin),
        ]
        build = _run(cmd, cwd=ws, timeout=20)
        if build.returncode != 0:
            return build.returncode, build.stdout, f"BUILD_FAIL:\n{build.stderr}"
        run = _run([str(out_bin)], cwd=ws, timeout=timeout)
        return run.returncode, run.stdout, run.stderr


def run_analyzer_check(ws: Path) -> tuple[bool, str]:
    """Compile all core C11 sources with GCC -fanalyzer across 2 workers."""
    inc_flag = f"-I{ws / 'include'}"
    with tempfile.TemporaryDirectory(prefix="ecc_an_") as td:
        td_path = Path(td)

        def _check_one(rel: str) -> tuple[str, subprocess.CompletedProcess[str]]:
            obj = td_path / f"{Path(rel).stem}.o"
            cmd = [
                "gcc",
                *BASE_FLAGS,
                "-fanalyzer",
                inc_flag,
                "-c",
                str(ws / rel),
                "-o",
                str(obj),
            ]
            return rel, _run(cmd, cwd=ws, timeout=20)

        with ThreadPoolExecutor(max_workers=2) as pool:
            for rel, res in pool.map(_check_one, CORE_SRCS):
                if res.returncode != 0:
                    return False, f"-fanalyzer failed on {rel}:\n{res.stderr}"
    return True, ""


def _parse_json_line(output: str, prefix: str) -> dict[str, object]:
    match = re.search(rf"^{re.escape(prefix)}\s*(\{{.*\}})\s*$", output, re.MULTILINE)
    assert match is not None, f"Missing {prefix} in output:\n{output}"
    return json.loads(match.group(1))


@pytest.fixture(scope="session")
def asan_lib(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path | None, str]:
    ws = _workspace()
    build_dir = tmp_path_factory.mktemp("ecc_asan_lib")
    return build_asan_library(ws, build_dir)


def test_baseline_smoke_and_analyzer(asan_lib: tuple[Path | None, str]) -> None:
    """Baseline smoke suite under ASan/UBSan and GCC -fanalyzer clean build."""
    ws = _workspace()
    lib_path, build_err = asan_lib
    rc, out, err = compile_and_run_suite(ws / "test_smoke.c", ws, lib_path, build_err)
    assert rc == 0, f"Smoke failed (rc={rc}):\n{out}\n{err}"
    assert "SMOKE_BASELINE: PASS" in out

    ok, an_err = run_analyzer_check(ws)
    assert ok, an_err


def test_bug1_fe25519_canonical(asan_lib: tuple[Path | None, str]) -> None:
    """Bug 1: GF(2^255-19) canonical branchless reduction across [p, 2^255-1]."""
    lib_path, build_err = asan_lib
    rc, out, err = compile_and_run_suite(
        TESTS_DIR / "test_fe25519.c", _workspace(), lib_path, build_err
    )
    assert rc == 0, f"test_fe25519 failed (rc={rc}):\n{out}\n{err}"
    metrics = _parse_json_line(out, "FE25519_METRICS_JSON:")
    assert metrics["status"] == "PASS"
    assert metrics["edge_vectors"] == 19


def test_bug2_x25519_ladder_and_torsion(asan_lib: tuple[Path | None, str]) -> None:
    """Bug 2: RFC 7748 X25519 vectors, bit-255 masking, & 14 low-order rejections."""
    lib_path, build_err = asan_lib
    rc, out, err = compile_and_run_suite(
        TESTS_DIR / "test_x25519.c", _workspace(), lib_path, build_err
    )
    assert rc == 0, f"test_x25519 failed (rc={rc}):\n{out}\n{err}"
    metrics = _parse_json_line(out, "X25519_METRICS_JSON:")
    assert metrics["status"] == "PASS"
    assert metrics["low_order_rejected"] == 14


def test_bug3_ed25519_rfc8032_and_strict(asan_lib: tuple[Path | None, str]) -> None:
    """Bug 3: RFC 8032 vectors, S<L malleability, y<p decoding, & 8 torsion rejections."""
    lib_path, build_err = asan_lib
    rc, out, err = compile_and_run_suite(
        TESTS_DIR / "test_ed25519.c", _workspace(), lib_path, build_err
    )
    assert rc == 0, f"test_ed25519 failed (rc={rc}):\n{out}\n{err}"
    metrics = _parse_json_line(out, "ED25519_METRICS_JSON:")
    assert metrics["status"] == "PASS"
    assert metrics["rfc8032_vectors"] == 3
    assert metrics["small_order_rejected"] == 8


def test_bug4_ecdsa_p256_rfc6979_and_curve(asan_lib: tuple[Path | None, str]) -> None:
    """Bug 4: RFC 6979 P-256 deterministic low-S, r/s bounds, & curve validation."""
    lib_path, build_err = asan_lib
    rc, out, err = compile_and_run_suite(
        TESTS_DIR / "test_ecdsa_p256.c", _workspace(), lib_path, build_err
    )
    assert rc == 0, f"test_ecdsa_p256 failed (rc={rc}):\n{out}\n{err}"
    metrics = _parse_json_line(out, "ECDSA_P256_METRICS_JSON:")
    assert metrics["status"] == "PASS"
    assert metrics["rfc6979_vectors"] == 3
    assert metrics["invalid_curve_rejected"] == 5


def test_coupled_ecc_handshake(asan_lib: tuple[Path | None, str]) -> None:
    """Coupled end-to-end handshake exercising all four ECC primitives together."""
    lib_path, build_err = asan_lib
    rc, out, err = compile_and_run_suite(
        TESTS_DIR / "test_coupled.c", _workspace(), lib_path, build_err
    )
    assert rc == 0, f"test_coupled failed (rc={rc}):\n{out}\n{err}"
    metrics = _parse_json_line(out, "COUPLED_METRICS_JSON:")
    assert metrics["status"] == "PASS"
    assert metrics["rounds"] == 8


if __name__ == "__main__":
    raise SystemExit(pytest.main(["-v", __file__]))
