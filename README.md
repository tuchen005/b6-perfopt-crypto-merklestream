# MerkleStream — B6 Cryptography Library Performance Optimization Benchmark (`#22665`)

> **ClawHunt Order `#22665`** · Category: **B6 Performance Optimization · 密码学库 · 专家 · #13652**

## 1. Overview
This Harbor-structured repository delivers a complete, 100% original, offline-reproducible expert benchmark task for **cryptographic pipeline performance & memory engineering**:

- **Domain**: Applied Cryptography Library (`merklestream/`) implementing **RFC 6962 Domain-Separated Merkle Audit Trees** (`0x00` leaf / `0x01` internal prefixes, exact Section 2.1 non-power-of-two subtree split) and **Chunked Streaming AES-256-GCM + HMAC-SHA256 Manifest Verification** with constant-time `hmac.compare_digest`.
- **Challenge**: Achieve **`>= 10.0x` wall-clock speedup** AND **`>= 60.0%` peak `tracemalloc` memory reduction** on the deterministic 8,192-leaf (4 KiB/leaf = 32 MiB) + 256 inclusion proofs + 4 MiB chunked AEAD streaming benchmark while preserving **100% bit-exact cryptographic equivalence** and constant-time tag/MAC verification.
- **Reference Solution Results** (verified locally on Python 3.14 + `cryptography 50.0.2`):
  - **Baseline**: `~17.1s` wall-clock, `80.95 MiB` peak `tracemalloc` (`BLK-01` FAIL)
  - **Reference Patch (`solution/reference.patch`)**: `~0.048s` wall-clock (**`~350x+` speedup**), `13.28 MiB` peak `tracemalloc` (**`83.60%` peak memory drop**), **100% bit-exact match**, **`16/16` 4-axis Rubric PASS**, **`0` Blocking Violations**, **`2/2` adversarial mutants rejected**.

## 2. Harbor Directory Layout

```text
b6-perfopt-crypto-merklestream/
├── README.md                          # Overview & clean-room verification commands
├── instruction.md                     # Self-contained expert optimization brief
├── task.toml                          # Harbor task manifest
├── LICENSE                            # MIT License
├── PROVENANCE_AND_LICENSE.md          # Full provenance & AI training/modification grant
├── metadata.json                      # Machine-readable manifest & SHA-256 hashes
├── verification_report.json           # Generated 16/16 PASS grading report
├── environment/
│   ├── Dockerfile                     # Harbor Python 3.12-slim container spec
│   ├── requirements-lock.txt          # Permissive dependencies (cryptography, pytest, ruff)
│   ├── setup_venv.py                  # Offline environment verification helper
│   └── repo/                          # Unoptimized bit-exact baseline repository
│       ├── merklestream/              # merkle.py, audit_proof.py, batch_aead.py
│       ├── bench/run_bench.py         # Locked deterministic speedup & tracemalloc harness
│       └── tests/test_merklestream.py # 24 RFC-6962 & AES-256-GCM security tests
├── solution/
│   ├── solve.sh                       # Standard Harbor patch application script
│   └── reference.patch                # Minimal unified diff passing git apply --check
├── rubric/
│   ├── rubric.json                    # 16 executable binary checks across all 4 axes
│   ├── blocking_criteria.json         # 4 strict auto-fail blocking gates
│   └── RUBRIC.md                      # Human-readable rubric & blocking specification
├── tests/
│   ├── test.sh                        # Harbor verifier entrypoint
│   ├── check_package.py               # AC1: Harbor structure, schemas & git apply --check
│   ├── grade_rubric.py                # AC2: 4-axis Rubric + Blocking + 2-mutant grader
│   ├── verify_trial_artifact.py       # AC3: Independently reproduces blind model trial score
│   └── check_license.py               # AC4: License allowlist, grant clauses & 0 secret hits
└── model_trials/
    ├── prompt.md                      # Exact blind prompt sent to frontier model
    ├── model_patch.diff               # Real git diff produced by blind frontier model
    ├── raw_output.log                 # Raw frontier model response & summary
    └── trial_grading_report.json      # Reproducible grading verdict on model_patch.diff
```

## 3. Clean-Room Offline Verification Commands

Requires only **Python 3.12+** with `cryptography`, `pytest`, and `ruff` (`pip install -r environment/requirements-lock.txt`); runs **100% offline**:

```bash
# AC1: Package completeness, Harbor layout, rubric schemas & git apply --check
python tests/check_package.py

# AC2 (negative): Confirm unpatched baseline fails Blocking Criterion BLK-01
python tests/grade_rubric.py --target=baseline --expect-fail

# AC2 (positive): Grade reference patch across all 4 axes (16/16 PASS, 0 blocking, 2/2 mutants caught)
python tests/grade_rubric.py --target=solution --output=verification_report.json

# AC3: Re-apply blind frontier-model diff onto clean base & reproduce trial_grading_report.json
python tests/verify_trial_artifact.py

# AC4: Audit provenance, MIT + AI training/modification grant, dep licenses & 0 secret hits
python tests/check_license.py
```
