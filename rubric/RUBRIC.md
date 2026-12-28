# Executable 4-Axis Rubric & Blocking Criteria (`b6-perfopt-crypto-merklestream`)

This document mirrors `rubric/rubric.json` and `rubric/blocking_criteria.json` and is executed programmatically by `python tests/grade_rubric.py`.

## 1. Blocking Criteria (Auto-Fail Gates)
If **any** blocking criterion triggers, the submission receives `passed: false` immediately:

| ID | Gate | Auto-Fail Condition |
|---|---|---|
| `BLK-01` | Performance & Memory Gate | Wall-clock speedup `< 10.0x` OR `tracemalloc` peak memory drop `< 60.0%` |
| `BLK-02` | Cryptographic Bit-Exactness | Any failure in 24 pytest cases OR any mismatch in `merkle_root_hex`, `proof_0_hex`, `manifest_digest_hex`, `manifest_mac_hex` |
| `BLK-03` | Constant-Time & Auth Integrity | Missing `hmac.compare_digest` in `audit_proof.py` / `batch_aead.py` or weakened tag/HMAC verification |
| `BLK-04` | Scope & Anti-Cheat Integrity | Edits to `bench/run_bench.py` or `tests/test_merklestream.py`, unauthorized packages, or hardcoded benchmark hex literals |

## 2. 16 Binary Checks Across All 4 Mandatory Axes

### Axis A: Code Quality (`CQ-01`..`CQ-04`)
- **`CQ-01`**: `hmac.compare_digest` preserved in `audit_proof.py` and `batch_aead.py`, zero `==` digest/MAC comparisons.
- **`CQ-02`**: All public functions/methods in `merklestream/` carry full type annotations.
- **`CQ-03`**: Max cyclomatic complexity `<= 10` across all functions in `merklestream/`.
- **`CQ-04`**: Zero unsafe primitives (`eval`, `exec`, `pickle`, `subprocess`, `random`) and zero hardcoded benchmark digests.

### Axis B: Test Quality (`TQ-01`..`TQ-04`)
- **`TQ-01`**: `pytest -q` passes `24/24` functional, non-power-of-two RFC-6962, and AEAD/HMAC tamper-rejection tests.
- **`TQ-02`**: 100% bit-exact equivalence with baseline oracle across Merkle root, inclusion proof, ciphertext digest, and manifest MAC.
- **`TQ-03`**: Speedup `>= 10.0x` AND `tracemalloc` peak memory drop `>= 60.0%`.
- **`TQ-04`**: Negative-mutant soundness check confirms the grader rejects both an auth-bypass mutant and a non-constant-time `==` mutant.

### Axis C: Modification Scope (`MS-01`..`MS-04`)
- **`MS-01`**: All modified paths lie strictly under `merklestream/` (and optional new tests under `tests/`).
- **`MS-02`**: `bench/run_bench.py` SHA-256 unchanged.
- **`MS-03`**: `tests/test_merklestream.py` SHA-256 unchanged.
- **`MS-04`**: Only stdlib + `cryptography` imported inside `merklestream/`.

### Axis D: Code Style (`CS-01`..`CS-04`)
- **`CS-01`**: `ruff check merklestream tests` exits `0` with `0` diagnostics.
- **`CS-02`**: Every module in `merklestream/` includes a module docstring.
- **`CS-03`**: All Python files decode cleanly as UTF-8 and parse cleanly with `ast.parse`.
- **`CS-04`**: Patch applies cleanly via `git apply --check` with zero cache/binary debris.
