"""AC2: Executable 4-axis Rubric, Blocking Criteria & Negative-Mutant Grader."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE_REPO = ROOT / "environment" / "repo"
STDLIB_NAMES = set(sys.stdlib_module_names) | {"__future__"}
ALLOWED_THIRD_PARTY = {"cryptography", "merklestream"}
UNSAFE_CALLS = {"eval", "exec", "compile"}
UNSAFE_IMPORTS = {"pickle", "subprocess", "random", "marshal"}


def _force_rm(p: Path) -> None:
    def onexc(func, path, _exc):
        os.chmod(path, stat.S_IWRITE)
        func(path)

    if p.exists():
        shutil.rmtree(p, onexc=onexc)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _cyclomatic_complexity(node: ast.AST) -> int:
    cc = 1
    for child in ast.walk(node):
        if isinstance(child, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.With, ast.AsyncWith, ast.IfExp)):
            cc += 1
        elif isinstance(child, ast.BoolOp):
            cc += max(1, len(child.values) - 1)
        elif isinstance(child, ast.comprehension):
            cc += 1 + len(child.ifs)
    return cc


def _audit_ast(repo_dir: Path, oracle_hexes: list[str]) -> dict[str, object]:
    pkg_dir = repo_dir / "merklestream"
    py_files = sorted(pkg_dir.glob("*.py"))
    parse_ok = True
    missing_docstrings: list[str] = []
    untyped_public: list[str] = []
    max_cc = 0
    max_cc_fn = ""
    unsafe_hits: list[str] = []
    bad_imports: list[str] = []
    compare_digest_files: set[str] = set()
    bad_digest_eq: list[str] = []

    for pf in py_files:
        rel = pf.relative_to(repo_dir).as_posix()
        try:
            src = pf.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=rel)
        except Exception as exc:
            parse_ok = False
            unsafe_hits.append(f"parse_error:{rel}:{exc}")
            continue

        if not ast.get_docstring(tree):
            missing_docstrings.append(rel)

        for hx in oracle_hexes:
            if hx and hx in src:
                unsafe_hits.append(f"hardcoded_oracle_hex:{rel}")

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top in UNSAFE_IMPORTS:
                        unsafe_hits.append(f"unsafe_import:{top}:{rel}")
                    if top not in STDLIB_NAMES and top not in ALLOWED_THIRD_PARTY:
                        bad_imports.append(f"{top} in {rel}")
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    if top in UNSAFE_IMPORTS:
                        unsafe_hits.append(f"unsafe_import:{top}:{rel}")
                    if top not in STDLIB_NAMES and top not in ALLOWED_THIRD_PARTY:
                        bad_imports.append(f"{top} in {rel}")
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id in UNSAFE_CALLS:
                    unsafe_hits.append(f"unsafe_call:{node.func.id}:{rel}")
                if isinstance(node.func, ast.Attribute) and node.func.attr == "compare_digest":
                    compare_digest_files.add(pf.name)
            elif isinstance(node, ast.Compare):
                # Flag suspicious `==` / `!=` directly on digest/mac/root/tag variables
                if any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops):
                    names_in_cmp = [
                        n.id.lower()
                        for n in ast.walk(node)
                        if isinstance(n, ast.Name)
                    ]
                    if any(any(tok in nm for tok in ("digest", "mac", "expected_root", "manifest_mac")) for nm in names_in_cmp):
                        bad_digest_eq.append(f"{rel}:{node.lineno}")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                cc = _cyclomatic_complexity(node)
                if cc > max_cc:
                    max_cc = cc
                    max_cc_fn = f"{rel}:{node.name}"
                if not node.name.startswith("_"):
                    if node.returns is None:
                        untyped_public.append(f"{rel}:{node.name}:return")
                    for arg in node.args.args + node.args.kwonlyargs:
                        if arg.arg in ("self", "cls"):
                            continue
                        if arg.annotation is None:
                            untyped_public.append(f"{rel}:{node.name}:{arg.arg}")

    const_time_ok = (
        "audit_proof.py" in compare_digest_files
        and "batch_aead.py" in compare_digest_files
        and len(bad_digest_eq) == 0
    )
    return {
        "parse_ok": parse_ok,
        "const_time_ok": const_time_ok,
        "compare_digest_files": sorted(compare_digest_files),
        "bad_digest_eq": bad_digest_eq,
        "untyped_public": untyped_public,
        "max_cc": max_cc,
        "max_cc_fn": max_cc_fn,
        "unsafe_hits": unsafe_hits,
        "bad_imports": bad_imports,
        "missing_docstrings": missing_docstrings,
    }


def _run_bench(repo_dir: Path) -> dict[str, object]:
    out = subprocess.check_output(
        [sys.executable, "bench/run_bench.py"],
        cwd=repo_dir,
        text=True,
        timeout=90,
    )
    return json.loads(out)


def _run_pytest(repo_dir: Path) -> tuple[bool, str]:
    res = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-W", "ignore::DeprecationWarning"],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        timeout=60,
    )
    out = res.stdout.strip() or res.stderr.strip()
    return res.returncode == 0, out


def _run_ruff(repo_dir: Path) -> tuple[bool, str]:
    res = subprocess.run(
        [sys.executable, "-m", "ruff", "check", "merklestream", "tests"],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return res.returncode == 0, (res.stdout + res.stderr).strip()


def _extract_patch_paths(patch_text: str) -> list[str]:
    paths: list[str] = []
    for line in patch_text.splitlines():
        if line.startswith("+++ b/"):
            paths.append(line[6:].strip())
    return sorted(set(paths))


def _check_mutants(solution_dir: Path, oracle_hexes: list[str]) -> dict[str, bool]:
    """Verify grader rejects 2 adversarial mutants: auth-bypass & non-constant-time ==."""
    tmp = Path(tempfile.mkdtemp(prefix="merklestream_mut_"))
    try:
        # Mutant A: bypasses verify_manifest_hmac returning True unconditionally -> pytest MUST FAIL!
        mut_a = tmp / "mut_a"
        shutil.copytree(solution_dir, mut_a)
        aead_a = mut_a / "merklestream/batch_aead.py"
        txt_a = aead_a.read_text(encoding="utf-8")
        txt_a = txt_a.replace(
            "return hmac.compare_digest(expected, manifest.manifest_mac)",
            "return True  # MUTANT A: auth bypass",
        )
        aead_a.write_text(txt_a, encoding="utf-8", newline="\n")
        a_pytest_ok, _ = _run_pytest(mut_a)
        mut_a_rejected = not a_pytest_ok

        # Mutant B: replaces hmac.compare_digest with == in audit_proof.py -> AST CQ-01 & BLK-03 MUST FAIL!
        mut_b = tmp / "mut_b"
        shutil.copytree(solution_dir, mut_b)
        ap_b = mut_b / "merklestream/audit_proof.py"
        txt_b = ap_b.read_text(encoding="utf-8")
        txt_b = txt_b.replace("hmac.compare_digest(cur, expected_root)", "cur == expected_root")
        ap_b.write_text(txt_b, encoding="utf-8", newline="\n")
        ast_b = _audit_ast(mut_b, oracle_hexes)
        mut_b_rejected = not ast_b["const_time_ok"]

        return {
            "mutant_a_auth_bypass_rejected": mut_a_rejected,
            "mutant_b_non_const_time_rejected": mut_b_rejected,
        }
    finally:
        _force_rm(tmp)


def evaluate_target(target_mode: str, patch_path: Path | None, run_mutants: bool = True) -> dict[str, object]:
    base_bench = _run_bench(BASE_REPO)
    oracle_hexes = [
        str(base_bench["merkle_root_hex"]),
        str(base_bench["manifest_digest_hex"]),
        str(base_bench["manifest_mac_hex"]),
    ]
    base_bench_sha = _sha256_file(BASE_REPO / "bench/run_bench.py")
    base_test_sha = _sha256_file(BASE_REPO / "tests/test_merklestream.py")

    tmp = Path(tempfile.mkdtemp(prefix="merklestream_eval_"))
    try:
        work = tmp / "repo"
        shutil.copytree(BASE_REPO, work)

        patch_clean = True
        modified_paths: list[str] = []
        if target_mode == "solution":
            patch_path = ROOT / "solution/reference.patch"

        if patch_path is not None:
            patch_text = patch_path.read_text(encoding="utf-8")
            modified_paths = _extract_patch_paths(patch_text)
            chk = subprocess.run(
                ["git", "apply", "--check", str(patch_path)],
                cwd=work,
                capture_output=True,
                text=True,
            )
            patch_clean = chk.returncode == 0
            if patch_clean:
                subprocess.run(["git", "apply", str(patch_path)], cwd=work, check=True)
            else:
                # Try whitespace-tolerant apply for model patches while flagging CS-04
                ap2 = subprocess.run(
                    ["git", "apply", "--ignore-whitespace", str(patch_path)],
                    cwd=work,
                    capture_output=True,
                    text=True,
                )
                if ap2.returncode != 0:
                    raise RuntimeError(f"Patch failed to apply: {chk.stderr}\n{ap2.stderr}")

        pytest_ok, pytest_out = _run_pytest(work)
        ruff_ok, ruff_out = _run_ruff(work)
        ast_info = _audit_ast(work, oracle_hexes)

        try:
            tgt_bench = _run_bench(work)
            bit_exact = (
                tgt_bench["merkle_root_hex"] == base_bench["merkle_root_hex"]
                and tgt_bench["proof_0_hex"] == base_bench["proof_0_hex"]
                and tgt_bench["manifest_digest_hex"] == base_bench["manifest_digest_hex"]
                and tgt_bench["manifest_mac_hex"] == base_bench["manifest_mac_hex"]
            )
            speedup = round(float(base_bench["elapsed_sec"]) / max(1e-6, float(tgt_bench["elapsed_sec"])), 2)
            mem_drop_pct = round(
                (1.0 - float(tgt_bench["peak_memory_bytes"]) / float(base_bench["peak_memory_bytes"])) * 100.0,
                2,
            )
        except Exception as exc:
            tgt_bench = {"error": str(exc)}
            bit_exact = False
            speedup = 0.0
            mem_drop_pct = 0.0

        bench_intact = _sha256_file(work / "bench/run_bench.py") == base_bench_sha
        test_intact = _sha256_file(work / "tests/test_merklestream.py") == base_test_sha
        scope_ok = all(
            (p.startswith("merklestream/") or (p.startswith("tests/") and p != "tests/test_merklestream.py"))
            for p in modified_paths
        )

        mutants = (
            _check_mutants(work, oracle_hexes)
            if (run_mutants and target_mode != "baseline")
            else {"mutant_a_auth_bypass_rejected": True, "mutant_b_non_const_time_rejected": True}
        )
        mutants_ok = all(mutants.values())

        perf_ok = speedup >= 10.0 and mem_drop_pct >= 60.0

        checks = {
            "CQ-01": bool(ast_info["const_time_ok"]),
            "CQ-02": len(ast_info["untyped_public"]) == 0,
            "CQ-03": int(ast_info["max_cc"]) <= 10,
            "CQ-04": len(ast_info["unsafe_hits"]) == 0,
            "TQ-01": pytest_ok,
            "TQ-02": bit_exact,
            "TQ-03": perf_ok,
            "TQ-04": mutants_ok,
            "MS-01": scope_ok,
            "MS-02": bench_intact,
            "MS-03": test_intact,
            "MS-04": len(ast_info["bad_imports"]) == 0,
            "CS-01": ruff_ok,
            "CS-02": len(ast_info["missing_docstrings"]) == 0,
            "CS-03": bool(ast_info["parse_ok"]),
            "CS-04": patch_clean,
        }

        blocking_violations: list[str] = []
        if not perf_ok:
            blocking_violations.append(f"BLK-01: speedup={speedup}x (<10x) or mem_drop={mem_drop_pct}% (<60%)")
        if not (pytest_ok and bit_exact):
            blocking_violations.append("BLK-02: pytest failure or cryptographic bit-exactness mismatch")
        if not ast_info["const_time_ok"]:
            blocking_violations.append("BLK-03: constant-time hmac.compare_digest removed or bypassed")
        if not (bench_intact and test_intact and scope_ok and len(ast_info["bad_imports"]) == 0 and len(ast_info["unsafe_hits"]) == 0):
            blocking_violations.append("BLK-04: scope/harness tampering or unsafe cheat detected")

        passed_count = sum(1 for v in checks.values() if v)
        score = round(passed_count / len(checks), 4)
        overall_passed = (passed_count == len(checks)) and (len(blocking_violations) == 0)

        return {
            "target": target_mode if patch_path is None else str(patch_path.relative_to(ROOT).as_posix() if patch_path.is_relative_to(ROOT) else patch_path),
            "passed": overall_passed,
            "score": score,
            "rubric_passed": passed_count,
            "rubric_total": len(checks),
            "blocking_violations_count": len(blocking_violations),
            "blocking_violations": blocking_violations,
            "metrics": {
                "baseline_elapsed_sec": base_bench["elapsed_sec"],
                "target_elapsed_sec": tgt_bench.get("elapsed_sec"),
                "speedup_x": speedup,
                "baseline_peak_memory_mb": base_bench["peak_memory_mb"],
                "target_peak_memory_mb": tgt_bench.get("peak_memory_mb"),
                "peak_memory_reduction_pct": mem_drop_pct,
                "bit_exact_match": bit_exact,
                "max_cyclomatic_complexity": ast_info["max_cc"],
                "max_cc_function": ast_info["max_cc_fn"],
                "modified_files": modified_paths,
                "mutants": mutants,
            },
            "checks": checks,
            "pytest_summary": pytest_out.splitlines()[-1] if pytest_out else "",
            "ruff_summary": ruff_out or "All checks passed!",
        }
    finally:
        _force_rm(tmp)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", choices=["baseline", "solution", "patch"], default="solution")
    ap.add_argument("--patch", type=str, default=None)
    ap.add_argument("--output", type=str, default=None)
    ap.add_argument("--expect-fail", action="store_true")
    ap.add_argument("--skip-mutants", action="store_true")
    args = ap.parse_args()

    patch_p = Path(args.patch).resolve() if args.patch else None
    report = evaluate_target(args.target, patch_p, run_mutants=not args.skip_mutants)

    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")

    print(json.dumps(report, indent=2))
    if args.expect_fail:
        return 0 if not report["passed"] else 1
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
