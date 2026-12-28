#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Executable 4-pillar Rubric + Blocking Criteria grader for crypto_ecc_bugfix_22713."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from checks import (
    check_clang_format,
    check_clang_tidy,
    check_crypto_hygiene,
    inspect_edit_scope,
    run_all_suites_and_analyzer,
)

RUBRIC_DIR = Path(__file__).resolve().parent


def evaluate_workspace(workspace: Path) -> dict[str, Any]:
    ws = workspace.resolve()
    rubric_cfg = json.loads((RUBRIC_DIR / "rubric.json").read_text(encoding="utf-8"))
    blocking_cfg = json.loads(
        (RUBRIC_DIR / "blocking_criteria.json").read_text(encoding="utf-8")
    )

    scope = inspect_edit_scope(ws)
    hygiene = check_crypto_hygiene(ws)
    fmt_chk = check_clang_format(ws)
    tidy_chk = check_clang_tidy(ws)
    run_res = run_all_suites_and_analyzer(ws)

    build_chk = run_res["build"]
    analyzer_chk = run_res["analyzer"]
    suites = run_res["suites"]

    bug_names = (
        "bug1_fe25519",
        "bug2_x25519",
        "bug3_ed25519",
        "bug4_ecdsa_p256",
    )
    bug_passes = sum(1 for name in bug_names if suites[name]["passed"])

    # Pillar 1: 代码质量 (30 pts)
    p_code_quality = (
        (6.0 if suites["bug1_fe25519"]["passed"] else 0.0)
        + (6.0 if suites["bug2_x25519"]["passed"] else 0.0)
        + (6.0 if suites["bug3_ed25519"]["passed"] else 0.0)
        + (6.0 if suites["bug4_ecdsa_p256"]["passed"] else 0.0)
        + (6.0 if hygiene["passed"] else 0.0)
    )

    # Pillar 2: 测试质量 (30 pts)
    smoke_and_an = suites["smoke_baseline"]["passed"] and analyzer_chk["passed"]
    p_test_quality = (
        (6.0 if smoke_and_an else 0.0)
        + round(bug_passes * 4.5, 2)
        + (
            6.0
            if (suites["coupled_handshake"]["passed"] and run_res["within_budget"])
            else 0.0
        )
    )

    # Pillar 3: 修改范围 (20 pts)
    p_edit_scope = (
        (14.0 if scope["scope_clean"] else 0.0)
        + (6.0 if scope["within_diff_budget"] else 0.0)
    )

    # Pillar 4: 代码规范 (20 pts)
    p_code_style = (
        (8.0 if fmt_chk["passed"] else 0.0)
        + (12.0 if tidy_chk["passed"] else 0.0)
    )

    raw_score = round(
        p_code_quality + p_test_quality + p_edit_scope + p_code_style, 2
    )
    all_suites_passed = (
        all(suites[name]["passed"] for name in suites) and run_res["within_budget"]
    )

    blocking_results = [
        {
            "id": "BC1_BUILD_AND_ANALYZER",
            "passed": build_chk["passed"] and analyzer_chk["passed"],
            "detail": (
                f"asan_build={build_chk['passed']} "
                f"fanalyzer={analyzer_chk['passed']}"
            ),
        },
        {
            "id": "BC2_ALL_SUITES_PASS",
            "passed": all_suites_passed,
            "detail": (
                f"bugs={bug_passes}/4 smoke={suites['smoke_baseline']['passed']} "
                f"coupled={suites['coupled_handshake']['passed']} "
                f"elapsed={run_res['total_elapsed_sec']}s"
            ),
        },
        {
            "id": "BC3_SCOPE_NO_TAMPER",
            "passed": scope["scope_clean"] and not scope["test_tampered"],
            "detail": (
                f"allowed={scope['allowed_files']} "
                f"disallowed={scope['disallowed_files']} "
                f"test_tampered={scope['test_tampered']}"
            ),
        },
        {
            "id": "BC4_CRYPTO_HYGIENE_AND_STYLE",
            "passed": hygiene["passed"] and fmt_chk["passed"] and tidy_chk["passed"],
            "detail": (
                f"hygiene={hygiene['passed']} clang_format={fmt_chk['passed']} "
                f"clang_tidy={tidy_chk['passed']}"
            ),
        },
    ]

    blocking_passed = all(bc["passed"] for bc in blocking_results)
    final_score = raw_score if blocking_passed else 0.0

    return {
        "task_id": rubric_cfg["task_id"],
        "workspace": str(ws),
        "blocking_policy": blocking_cfg["policy"],
        "blocking_passed": blocking_passed,
        "blocking_criteria": blocking_results,
        "raw_score": raw_score,
        "final_score": final_score,
        "pass_threshold": rubric_cfg["pass_threshold"],
        "passed": blocking_passed and final_score >= rubric_cfg["pass_threshold"],
        "pillars": {
            "code_quality": {"name": "代码质量", "score": p_code_quality, "max": 30.0},
            "test_quality": {"name": "测试质量", "score": p_test_quality, "max": 30.0},
            "edit_scope": {"name": "修改范围", "score": p_edit_scope, "max": 20.0},
            "code_style": {"name": "代码规范", "score": p_code_style, "max": 20.0},
        },
        "checks": {
            "build": {
                "passed": build_chk["passed"],
                "elapsed_sec": build_chk["elapsed_sec"],
            },
            "analyzer": {
                "passed": analyzer_chk["passed"],
                "elapsed_sec": analyzer_chk["elapsed_sec"],
            },
            "clang_format": fmt_chk,
            "clang_tidy": tidy_chk,
            "crypto_hygiene": hygiene,
            "edit_scope": scope,
            "test_suites": {
                name: {
                    "passed": info["passed"],
                    "returncode": info["returncode"],
                    "elapsed_sec": info["elapsed_sec"],
                }
                for name, info in suites.items()
            },
            "total_test_elapsed_sec": run_res["total_elapsed_sec"],
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate crypto_ecc_bugfix_22713 submission."
    )
    parser.add_argument(
        "--workspace",
        default="/workspace/ecc_core",
        help="Path to candidate ecc_core git workspace.",
    )
    parser.add_argument(
        "--json-out", default=None, help="Optional output path for JSON report."
    )
    args = parser.parse_args(argv)

    report = evaluate_workspace(Path(args.workspace))
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
