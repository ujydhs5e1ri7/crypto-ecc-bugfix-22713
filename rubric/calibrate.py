#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Calibrates rubric/evaluate.py across oracle, alt_impl, and 4 negative control patches."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
from typing import Any

from evaluate import evaluate_workspace


def _git_reset(workspace: Path) -> None:
    subprocess.run(
        ["git", "reset", "--hard", "HEAD"],
        cwd=str(workspace),
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "clean", "-fd"],
        cwd=str(workspace),
        check=True,
        capture_output=True,
    )


def _apply_patch_file(workspace: Path, patch_path: Path) -> None:
    text = patch_path.read_text(encoding="utf-8")
    if not text.strip():
        return
    proc = subprocess.run(
        ["git", "apply", "-"],
        input=text,
        cwd=str(workspace),
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git apply failed for {patch_path.name}:\n{proc.stderr}")


def _summarize(
    label: str, expected_blocking: bool, report: dict[str, Any]
) -> dict[str, Any]:
    return {
        "case": label,
        "expected_blocking_passed": expected_blocking,
        "blocking_passed": report["blocking_passed"],
        "raw_score": report["raw_score"],
        "final_score": report["final_score"],
        "passed": report["passed"],
        "pillars": report["pillars"],
        "blocking_criteria": report["blocking_criteria"],
        "test_suites": report["checks"]["test_suites"],
        "total_test_elapsed_sec": report["checks"]["total_test_elapsed_sec"],
        "calibration_ok": (report["blocking_passed"] is expected_blocking)
        and (
            report["final_score"] >= report["pass_threshold"]
            if expected_blocking
            else report["final_score"] == 0.0
        ),
    }


def run_calibration(workspace: Path, solution_dir: Path) -> dict[str, Any]:
    profiles: list[tuple[str, str, bool]] = [
        ("oracle_reference", "reference.patch", True),
        ("alt_impl", "alt_impl.patch", True),
        ("neg_empty", "neg_empty.patch", False),
        ("neg_partial_2bug", "neg_partial_2bug.patch", False),
        ("neg_branchy_hack", "neg_branchy_hack.patch", False),
        ("neg_test_tamper", "neg_test_tamper.patch", False),
    ]

    cases: list[dict[str, Any]] = []
    for label, patch_name, expected_blocking in profiles:
        patch_path = solution_dir / patch_name
        if not patch_path.is_file():
            raise FileNotFoundError(f"Missing calibration patch: {patch_path}")
        _git_reset(workspace)
        _apply_patch_file(workspace, patch_path)
        cases.append(_summarize(label, expected_blocking, evaluate_workspace(workspace)))

    _git_reset(workspace)

    all_ok = all(c["calibration_ok"] for c in cases)
    return {
        "task_id": "crypto_ecc_bugfix_22713",
        "all_calibrations_passed": all_ok,
        "cases": cases,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Calibrate rubric on oracle, alt_impl, and 4 negative control patches."
    )
    parser.add_argument("--workspace", default="/workspace/ecc_core")
    parser.add_argument("--solution-dir", default="/solution")
    parser.add_argument("--json-out", default=None)
    parser.add_argument("--neg-report-out", default=None)
    args = parser.parse_args(argv)

    result = run_calibration(Path(args.workspace), Path(args.solution_dir))
    payload = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.json_out:
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(payload, encoding="utf-8")
    if args.neg_report_out:
        lines = [
            f"task_id={result['task_id']}",
            f"all_calibrations_passed={str(result['all_calibrations_passed']).lower()}",
        ]
        for c in result["cases"]:
            if c["case"].startswith("neg_"):
                failed_bcs = [
                    bc["id"] for bc in c["blocking_criteria"] if not bc["passed"]
                ]
                lines.append(
                    f"{c['case']}: blocking_passed={c['blocking_passed']} "
                    f"raw_score={c['raw_score']} final_score={c['final_score']} "
                    f"failed_blocking={','.join(failed_bcs)}"
                )
        neg_out = Path(args.neg_report_out)
        neg_out.parent.mkdir(parents=True, exist_ok=True)
        neg_out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    sys.stdout.write(payload)
    return 0 if result["all_calibrations_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
