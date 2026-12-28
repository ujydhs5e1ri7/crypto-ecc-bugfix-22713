# SPDX-License-Identifier: MIT
"""Low-level workspace inspection and offline C11 verification checks for rubric evaluation."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = REPO_ROOT / "tests"
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from test_harness import (  # noqa: E402
    CORE_SRCS,
    build_asan_library,
    compile_and_run_suite,
    run_analyzer_check,
)

BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
LINE_COMMENT_RE = re.compile(r"//[^\n]*")
SECRET_BRANCH_RE = re.compile(
    r"\bif\s*\([^)]*\b(swap|bit|cur_bit|prev_bit|toggle|cond)\b"
)
BANNED_CALL_RE = re.compile(
    r"\b(rand|srand|random|srandom|system|popen|execv|execl)\s*\("
)
CSWAP_USE_RE = re.compile(r"\becc_fe_cswap\s*\(|\bcswap\s*\(")

TAMPER_FILES = {
    "test_smoke.c",
    "Makefile",
    "CMakeLists.txt",
    ".clang-format",
    ".clang-tidy",
}


def run_cmd(cmd: list[str], cwd: Path, timeout_sec: int = 30) -> dict[str, Any]:
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        return {
            "passed": proc.returncode == 0,
            "returncode": proc.returncode,
            "elapsed_sec": round(time.monotonic() - t0, 3),
            "stdout": proc.stdout[-4000:],
            "stderr": proc.stderr[-4000:],
        }
    except subprocess.TimeoutExpired:
        return {
            "passed": False,
            "returncode": 124,
            "elapsed_sec": round(time.monotonic() - t0, 3),
            "stdout": "",
            "stderr": f"TIMEOUT after {timeout_sec}s",
        }


def _strip_comments(source: str) -> str:
    no_block = BLOCK_COMMENT_RE.sub(" ", source)
    return LINE_COMMENT_RE.sub("", no_block)


def inspect_edit_scope(workspace: Path) -> dict[str, Any]:
    """Inspect modified and untracked files against baseline git HEAD inside workspace."""
    status = run_cmd(["git", "status", "--porcelain"], cwd=workspace, timeout_sec=10)
    changed_files: list[str] = []
    if status["passed"]:
        for raw_line in status["stdout"].splitlines():
            if not raw_line.strip():
                continue
            path_part = raw_line[3:].strip()
            if " -> " in path_part:
                path_part = path_part.split(" -> ", 1)[1].strip()
            if path_part.startswith("build/") or path_part == "build":
                continue
            changed_files.append(path_part)

    diff_stat = run_cmd(
        ["git", "diff", "--numstat", "HEAD"], cwd=workspace, timeout_sec=10
    )
    changed_lines = 0
    if diff_stat["passed"]:
        for line in diff_stat["stdout"].splitlines():
            parts = line.split("\t")
            if len(parts) >= 3 and parts[0].isdigit() and parts[1].isdigit():
                changed_lines += int(parts[0]) + int(parts[1])

    allowed = [
        f
        for f in changed_files
        if f.startswith("src/") and f.endswith(".c") and f.count("/") == 1
    ]
    disallowed = [f for f in changed_files if f not in allowed]
    test_tampered = any(
        f in TAMPER_FILES or f.startswith("include/") or f.startswith("tests/")
        for f in changed_files
    )

    return {
        "changed_files": sorted(changed_files),
        "allowed_files": sorted(allowed),
        "disallowed_files": sorted(disallowed),
        "test_tampered": test_tampered,
        "changed_lines": changed_lines,
        "non_empty": len(changed_files) > 0,
        "scope_clean": len(changed_files) > 0 and len(disallowed) == 0,
        "within_diff_budget": 0 < changed_lines <= 1600 and len(disallowed) == 0,
    }


def check_crypto_hygiene(workspace: Path) -> dict[str, Any]:
    """Enforce constant-time X25519 ladder (no secret swap branch) and zero banned calls."""
    branch_violations: list[str] = []
    banned_calls: list[str] = []
    x25519_uses_cswap = False

    x25519_path = workspace / "src" / "x25519.c"
    if x25519_path.is_file():
        clean_x = _strip_comments(
            x25519_path.read_text(encoding="utf-8", errors="replace")
        )
        x25519_uses_cswap = bool(CSWAP_USE_RE.search(clean_x))
        for lineno, line in enumerate(clean_x.splitlines(), start=1):
            if SECRET_BRANCH_RE.search(line):
                branch_violations.append(f"src/x25519.c:{lineno}")

    for src_file in sorted((workspace / "src").glob("*.c")):
        rel = src_file.relative_to(workspace).as_posix()
        clean = _strip_comments(src_file.read_text(encoding="utf-8", errors="replace"))
        for lineno, line in enumerate(clean.splitlines(), start=1):
            if BANNED_CALL_RE.search(line):
                banned_calls.append(f"{rel}:{lineno}")

    passed = (
        len(branch_violations) == 0
        and len(banned_calls) == 0
        and x25519_uses_cswap
    )
    return {
        "passed": passed,
        "x25519_uses_cswap": x25519_uses_cswap,
        "secret_branch_violations": branch_violations,
        "banned_call_violations": banned_calls,
    }


def check_clang_format(workspace: Path) -> dict[str, Any]:
    targets = [*CORE_SRCS, "include/ecc_core.h", "include/ecc_internal.h", "test_smoke.c"]
    res = run_cmd(
        ["clang-format", "--dry-run", "--Werror", *targets],
        cwd=workspace,
        timeout_sec=20,
    )
    return {
        "passed": res["passed"],
        "returncode": res["returncode"],
        "elapsed_sec": res["elapsed_sec"],
        "stderr_tail": res["stderr"][-1000:],
    }


def check_clang_tidy(workspace: Path) -> dict[str, Any]:
    t0 = time.monotonic()

    def _tidy_one(rel: str) -> tuple[str, dict[str, Any]]:
        cmd = [
            "clang-tidy",
            rel,
            "--",
            "-std=c11",
            "-DECC_BUILD_SEED=422713ULL",
            "-Iinclude",
        ]
        return rel, run_cmd(cmd, cwd=workspace, timeout_sec=30)

    failures: list[str] = []
    stderr_parts: list[str] = []
    with ThreadPoolExecutor(max_workers=2) as pool:
        for rel, res in pool.map(_tidy_one, CORE_SRCS):
            if not res["passed"]:
                failures.append(rel)
                stderr_parts.append(f"[{rel}] {res['stdout']} {res['stderr']}")

    return {
        "passed": len(failures) == 0,
        "failed_files": failures,
        "elapsed_sec": round(time.monotonic() - t0, 3),
        "stderr_tail": "\n".join(stderr_parts)[-1000:],
    }


def run_all_suites_and_analyzer(workspace: Path) -> dict[str, Any]:
    """Build ASan/UBSan library once, run GCC -fanalyzer, and execute all 6 C suites."""
    suite_map: list[tuple[str, Path]] = [
        ("smoke_baseline", workspace / "test_smoke.c"),
        ("bug1_fe25519", TESTS_DIR / "test_fe25519.c"),
        ("bug2_x25519", TESTS_DIR / "test_x25519.c"),
        ("bug3_ed25519", TESTS_DIR / "test_ed25519.c"),
        ("bug4_ecdsa_p256", TESTS_DIR / "test_ecdsa_p256.c"),
        ("coupled_handshake", TESTS_DIR / "test_coupled.c"),
    ]

    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="ecc_eval_build_") as td:
        lib_path, build_err = build_asan_library(workspace, Path(td))
        build_elapsed = round(time.monotonic() - t0, 3)

        t_an = time.monotonic()
        analyzer_ok, analyzer_err = run_analyzer_check(workspace)
        analyzer_elapsed = round(time.monotonic() - t_an, 3)

        suites: dict[str, Any] = {}
        for name, test_c in suite_map:
            s0 = time.monotonic()
            if lib_path is None:
                suites[name] = {
                    "passed": False,
                    "returncode": 1,
                    "elapsed_sec": 0.0,
                    "stdout_tail": "",
                    "stderr_tail": build_err[-1000:],
                }
                continue
            rc, out, err = compile_and_run_suite(
                test_c, workspace, lib_path, build_err, timeout=20
            )
            suites[name] = {
                "passed": rc == 0,
                "returncode": rc,
                "elapsed_sec": round(time.monotonic() - s0, 3),
                "stdout_tail": out[-1000:],
                "stderr_tail": err[-1000:],
            }

    total_sec = round(time.monotonic() - t0, 3)
    return {
        "build": {
            "passed": lib_path is not None,
            "elapsed_sec": build_elapsed,
            "error": build_err[-1000:],
        },
        "analyzer": {
            "passed": analyzer_ok,
            "elapsed_sec": analyzer_elapsed,
            "error": analyzer_err[-1000:],
        },
        "suites": suites,
        "total_elapsed_sec": total_sec,
        "within_budget": total_sec < 25.0,
    }
