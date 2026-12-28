# Task Brief: MerkleStream Cryptographic Pipeline Performance Optimization

## Objective
You are given `merklestream/`, an original Python cryptographic audit and streaming authenticated-encryption library implementing:

1. **RFC 6962 Domain-Separated Merkle Audit Trees** (`merklestream/merkle.py`)
   - Leaf hash: `SHA256(0x00 || leaf_bytes)`
   - Internal node hash: `SHA256(0x01 || left_digest || right_digest)`
   - Non-power-of-two split: RFC 6962 Section 2.1 largest power of two strictly less than `n` (`k = 1 << ((n - 1).bit_length() - 1)`).
2. **Inclusion Proof Verification & Batch Auditing** (`merklestream/audit_proof.py`)
   - Constant-time root comparison via `hmac.compare_digest`.
3. **Chunked AES-256-GCM Streaming + HMAC-SHA256 Manifest Verification** (`merklestream/batch_aead.py`)
   - Per-chunk AEAD encryption/decryption binding `(session_id, chunk_index, is_final)` as Associated Authenticated Data (AAD), plus full-stream manifest HMAC verification using `hmac.compare_digest`.

The baseline implementation passes all 24 functional and RFC-6962 bit-exactness tests (`pytest -q`), **but suffers from severe algorithmic and memory-allocation bottlenecks**:
- Building an 8,192-leaf (4 KiB/leaf, 32 MiB) RFC-6962 Merkle tree and generating 256 inclusion proofs materializes full prefixed leaf copies in RAM and performs redundant recursive subtree hashing (`O(N^2)` in proof generation).
- Batch proof verification converts digests to/from hex strings repeatedly inside inner loops.
- Streaming AES-256-GCM encryption/decryption repeatedly concatenates `bytes` buffers (`O(M^2)` memory churn) and runs pure-Python byte-by-byte chunk copy & nonce loops over a 4 MiB payload.

## Required Optimization Goals (Hard Acceptance Gates)
Optimize `merklestream/` so that `python bench/run_bench.py` achieves **BOTH**:

1. **Wall-Clock Speedup `>= 10.0x`** relative to the baseline implementation on the fixed deterministic benchmark workload (8,192 x 4 KiB leaves + 256 inclusion proofs + 256 batch verifications + 4 MiB chunked AES-256-GCM streaming + manifest HMAC).
2. **Peak Memory Reduction `>= 60.0%`** measured by Python `tracemalloc` (`peak_bytes <= 0.40 * baseline_peak_bytes`).

## Non-Negotiable Invariants & Constraints
1. **Bit-Exact Cryptographic Equivalence**:
   - Every RFC-6962 Merkle root (including edge cases `n = 1, 2, 3, 5, 7, 16, 33, 64, 8192`), every inclusion proof path, every AES-256-GCM ciphertext/nonce/AAD tag, every decrypted plaintext, and every manifest HMAC MUST be **bit-for-bit identical** to the baseline specification.
2. **Preserved Security Properties**:
   - All digest and MAC/tag equality checks MUST retain constant-time `hmac.compare_digest` (never `==`).
   - Do NOT skip tag verification, weaken cipher parameters, or cache hardcoded benchmark inputs/outputs.
3. **Modification Scope**:
   - Edit ONLY files inside `merklestream/` (and optional additional unit tests in `tests/`).
   - Do **NOT** modify `bench/run_bench.py` or weaken existing assertions in `tests/test_merklestream.py`.
4. **Code Quality & Style**:
   - Keep full Python type annotations, modular clean functions (cyclomatic complexity `<= 10`), and zero `ruff check .` warnings.
   - Use only Python standard library + already-installed `cryptography` (no new external dependencies, no network calls).

## How to Verify Locally
```bash
pytest -q
python bench/run_bench.py
ruff check merklestream tests
```
