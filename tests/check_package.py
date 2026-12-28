"""AC1: Verify complete Harbor-structured B6 benchmark package & patch applicability."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

REQUIRED_FILES = [
    "README.md",
    "instruction.md",
    "task.toml",
    "LICENSE",
    "PROVENANCE_AND_LICENSE.md",
    "metadata.json",
    "environment/Dockerfile",
    "environment/requirements-lock.txt",
    "environment/setup_venv.py",
    "environment/repo/merklestream/__init__.py",
    "environment/repo/merklestream/merkle.py",
    "environment/repo/merklestream/audit_proof.py",
    "environment/repo/merklestream/batch_aead.py",
    "environment/repo/bench/run_bench.py",
    "environment/repo/tests/test_merklestream.py",
    "solution/solve.sh",
    "solution/reference.patch",
    "rubric/rubric.json",
    "rubric/blocking_criteria.json",
    "rubric/RUBRIC.md",
    "tests/test.sh",
    "tests/check_package.py",
    "tests/grade_rubric.py",
    "tests/verify_trial_artifact.py",
    "tests/check_license.py",
    "model_trials/prompt.md",
    "model_trials/model_patch.diff",
    "model_trials/raw_output.log",
    "model_trials/trial_grading_report.json",
]


def _force_rm(p: Path) -> None:
    def onexc(func, path, _exc):
        os.chmod(path, stat.S_IWRITE)
        func(path)

    if p.exists():
        shutil.rmtree(p, onexc=onexc)


def fail(msg: str) -> None:
    print(f"[FAIL] {msg}", file=sys.stderr)
    raise SystemExit(1)


def main() -> int:
    missing = [rel for rel in REQUIRED_FILES if not (ROOT / rel).exists()]
    if missing:
        fail(f"Missing required package files: {missing}")

    rubric = json.loads((ROOT / "rubric/rubric.json").read_text(encoding="utf-8"))
    blocking = json.loads((ROOT / "rubric/blocking_criteria.json").read_text(encoding="utf-8"))

    axes = {c["axis"] for c in rubric.get("checks", [])}
    expected_axes = {"code_quality", "test_quality", "modification_scope", "code_style"}
    if axes != expected_axes:
        fail(f"Rubric axes mismatch: got {axes}, expected {expected_axes}")
    if len(rubric.get("checks", [])) != 16:
        fail(f"Expected 16 rubric checks, got {len(rubric.get('checks', []))}")
    if len(blocking.get("blocking_criteria", [])) != 4:
        fail(f"Expected 4 blocking criteria, got {len(blocking.get('blocking_criteria', []))}")

    # Verify solution/reference.patch applies cleanly to a clean copy of environment/repo
    tmp = Path(tempfile.mkdtemp(prefix="merklestream_pkg_"))
    try:
        work = tmp / "repo"
        shutil.copytree(ROOT / "environment/repo", work)
        res = subprocess.run(
            ["git", "apply", "--check", str(ROOT / "solution/reference.patch")],
            cwd=work,
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            fail(f"git apply --check failed on solution/reference.patch: {res.stderr}")
    finally:
        _force_rm(tmp)

    print(json.dumps({
        "check": "check_package",
        "status": "PASS",
        "required_files_verified": len(REQUIRED_FILES),
        "rubric_axes": sorted(axes),
        "rubric_checks": len(rubric["checks"]),
        "blocking_criteria": len(blocking["blocking_criteria"]),
        "reference_patch_apply_check": "PASS",
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
