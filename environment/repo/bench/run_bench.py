"""Deterministic benchmark harness for MerkleStream (DO NOT MODIFY)."""

from __future__ import annotations

import hashlib
import json
import sys
import time
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from merklestream import (
    MerkleTree,
    batch_verify_proofs,
    decrypt_and_verify_stream,
    encrypt_stream_chunks,
)

LEAF_COUNT = 8192
LEAF_RECORD_BYTES = 4096  # 4 KiB audit records (32 MiB total input stream)
PROOF_SAMPLE_COUNT = 256
PAYLOAD_SIZE_BYTES = 4 * 1024 * 1024  # 4 MiB chunked streaming workload
CHUNK_SIZE = 65536


def _deterministic_bytes(seed_label: bytes, length: int) -> bytes:
    """Generate deterministic pseudo-random bytes via chained SHA-256 blocks."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(seed_label + counter.to_bytes(4, "big")).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def _build_workload() -> tuple[list[bytes], list[int], bytes, bytes, bytes, bytes, bytes]:
    pad = _deterministic_bytes(b"merklestream-leaf-pad", LEAF_RECORD_BYTES - 32)
    leaves = [
        hashlib.sha256(f"merklestream-leaf-{i:06d}".encode()).digest() + pad
        for i in range(LEAF_COUNT)
    ]
    step = max(1, LEAF_COUNT // PROOF_SAMPLE_COUNT)
    sample_indices = [(i * step) % LEAF_COUNT for i in range(PROOF_SAMPLE_COUNT)]
    enc_key = hashlib.sha256(b"merklestream-bench-enc-key").digest()
    mac_key = hashlib.sha256(b"merklestream-bench-mac-key").digest()
    session_id = b"SESS-22665-BENCH"
    base_nonce = hashlib.sha256(b"merklestream-bench-nonce").digest()[:12]
    seed_block = _deterministic_bytes(b"merklestream-payload-seed", 65536)
    payload = seed_block * (PAYLOAD_SIZE_BYTES // 65536)
    return leaves, sample_indices, enc_key, mac_key, session_id, base_nonce, payload


def run_benchmark() -> dict[str, object]:
    leaves, sample_indices, enc_key, mac_key, session_id, base_nonce, payload = _build_workload()

    tracemalloc.start()
    tracemalloc.reset_peak()
    t0 = time.perf_counter()

    # Phase 1: RFC 6962 Merkle Tree (8,192 x 2 KiB leaves) + 256 inclusion proofs + batch verify
    tree = MerkleTree(leaves)
    proof_items = [(leaves[idx], idx, tree.inclusion_proof(idx)) for idx in sample_indices]
    proofs_ok = batch_verify_proofs(proof_items, tree.leaf_count, tree.root)
    if not proofs_ok:
        raise RuntimeError("Benchmark Merkle proof verification failed")

    # Phase 2: 8 MiB chunked AES-256-GCM encrypt + manifest HMAC + decrypt/verify
    ct_chunks, manifest = encrypt_stream_chunks(
        enc_key=enc_key,
        mac_key=mac_key,
        session_id=session_id,
        base_nonce=base_nonce,
        payload=payload,
        chunk_size=CHUNK_SIZE,
    )
    recovered = decrypt_and_verify_stream(
        enc_key=enc_key,
        mac_key=mac_key,
        base_nonce=base_nonce,
        ct_chunks=ct_chunks,
        manifest=manifest,
    )
    if recovered != payload:
        raise RuntimeError("Benchmark decrypted payload mismatch")

    elapsed_sec = time.perf_counter() - t0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    return {
        "leaf_count": LEAF_COUNT,
        "leaf_record_bytes": LEAF_RECORD_BYTES,
        "proof_sample_count": PROOF_SAMPLE_COUNT,
        "payload_bytes": PAYLOAD_SIZE_BYTES,
        "merkle_root_hex": tree.root.hex(),
        "proof_0_hex": [p.hex() for p in proof_items[0][2]],
        "manifest_digest_hex": manifest.ciphertext_digest.hex(),
        "manifest_mac_hex": manifest.manifest_mac.hex(),
        "elapsed_sec": round(elapsed_sec, 6),
        "peak_memory_bytes": peak_bytes,
        "peak_memory_mb": round(peak_bytes / (1024 * 1024), 3),
    }


if __name__ == "__main__":
    result = run_benchmark()
    print(json.dumps(result, indent=2))
