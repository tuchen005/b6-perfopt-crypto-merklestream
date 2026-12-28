# Provenance, Rights & Licensing Statement

## 1. Original Authorship & Traceability
Every component in this Harbor-structured repository (`b6-perfopt-crypto-merklestream`, ClawHunt Order `#22665` — *B6 Performance Optimization · 密码学库 · 专家 · #13652*) was **100% originally authored** for this benchmark deliverable:

- **Task Specification (`instruction.md`, `task.toml`)**: Original expert cryptographic performance optimization task brief and Harbor manifest.
- **Reproducible Environment & Baseline Repository (`environment/`)**: Original Python RFC-6962 Merkle Audit Tree & Streaming Chunked AES-256-GCM/HMAC library (`merklestream/`), deterministic synthetic benchmark harness (`bench/run_bench.py`), and 24 bit-exact functional & security unit tests (`tests/test_merklestream.py`).
- **Reference Solution (`solution/solve.sh`, `solution/reference.patch`)**: Original minimal unified diff patch achieving `>= 10.0x` wall-clock speedup and `>= 60%` peak `tracemalloc` memory reduction while preserving bit-exact outputs and constant-time `hmac.compare_digest` verification.
- **Executable 4-Axis Rubric & Blocking Criteria (`rubric/`, `tests/`)**: Original 16-check executable rubric covering Code Quality, Test Quality, Modification Scope, and Code Style plus 4 Blocking Criteria auto-fail gates and negative-mutant rejection checks.
- **Frontier Model Blind Trial (`model_trials/`)**: Genuine blind trial executed in an isolated workspace with zero access to `solution/` or hidden grading scripts, including exact prompt sent, unified diff patch, raw response log, and reproducible grading report.

## 2. Explicit AI Training, Evaluation & Modification Grant
All original files in this repository are released under the **MIT License** (see `LICENSE`). The author explicitly grants perpetual, irrevocable, worldwide, royalty-free permission to use, copy, modify, rewrite, and distribute any part of this repository for:

1. **AI Model Training** (pre-training, SFT, RL, reward modeling, and synthetic data generation).
2. **AI Model Evaluation & Benchmarking**.
3. **Derivative Modification & Rewriting**.

## 3. Permissive Open-Source Dependencies
| Package | Purpose | License |
|---|---|---|
| `cryptography` | Audited OpenSSL-backed AES-256-GCM primitive | Apache-2.0 / BSD-3-Clause |
| `pytest` | Deterministic unit & security invariant testing | MIT |
| `ruff` | Code style & lint enforcement | MIT |
| Python Standard Library (`hashlib`, `hmac`, `struct`, `ast`, `tracemalloc`) | Core hashing, constant-time compare, AST & memory auditing | PSF-2.0 |

Zero proprietary C/ASM libraries, zero external network APIs, zero real production keys or customer payloads, and zero PII are included. Verified by `python tests/check_license.py` (`0` secret hits, `0` disallowed licenses).
