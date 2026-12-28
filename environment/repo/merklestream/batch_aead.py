"""Chunked AES-256-GCM streaming encryption and HMAC-SHA256 manifest verification (baseline)."""

from __future__ import annotations

import hashlib
import hmac
import struct
from collections.abc import Sequence
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CHUNK_HEADER_MAGIC = b"MSTR1"


@dataclass(frozen=True)
class StreamManifest:
    """Authenticated stream metadata binding chunk count, size, and tag digest."""

    session_id: bytes
    chunk_size: int
    total_chunks: int
    ciphertext_digest: bytes
    manifest_mac: bytes


def _derive_chunk_nonce(base_nonce: bytes, chunk_index: int) -> bytes:
    """Derive deterministic 96-bit per-chunk nonce via XOR with 64-bit chunk index."""
    if len(base_nonce) != 12:
        raise ValueError("base_nonce must be 12 bytes")
    idx_bytes = b"\x00\x00\x00\x00" + struct.pack(">Q", chunk_index)
    # Baseline bottleneck: Python byte-by-byte list comprehension + join
    return bytes([base_nonce[i] ^ idx_bytes[i] for i in range(12)])


def _build_chunk_aad(session_id: bytes, chunk_index: int, is_final: bool) -> bytes:
    """Construct canonical chunk Associated Authenticated Data."""
    flag = 1 if is_final else 0
    return CHUNK_HEADER_MAGIC + session_id + struct.pack(">QB", chunk_index, flag)


def compute_manifest_hmac(
    mac_key: bytes,
    session_id: bytes,
    chunk_size: int,
    total_chunks: int,
    ciphertext_digest: bytes,
) -> bytes:
    """Compute HMAC-SHA256 over canonical manifest fields."""
    body = session_id + struct.pack(">II", chunk_size, total_chunks) + ciphertext_digest
    return hmac.new(mac_key, body, hashlib.sha256).digest()


def verify_manifest_hmac(mac_key: bytes, manifest: StreamManifest) -> bool:
    """Verify StreamManifest HMAC using constant-time comparison."""
    expected = compute_manifest_hmac(
        mac_key=mac_key,
        session_id=manifest.session_id,
        chunk_size=manifest.chunk_size,
        total_chunks=manifest.total_chunks,
        ciphertext_digest=manifest.ciphertext_digest,
    )
    return hmac.compare_digest(expected, manifest.manifest_mac)


def encrypt_stream_chunks(
    enc_key: bytes,
    mac_key: bytes,
    session_id: bytes,
    base_nonce: bytes,
    payload: bytes,
    chunk_size: int = 65536,
) -> tuple[list[bytes], StreamManifest]:
    """Encrypt payload into authenticated AES-256-GCM chunks and produce StreamManifest."""
    if len(enc_key) != 32:
        raise ValueError("enc_key must be 32 bytes (AES-256)")
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")

    # Baseline bottleneck 1: copies entire payload and slices into full copies
    raw_copy = bytes(payload)
    total_len = len(raw_copy)
    raw_chunks: list[bytes] = []
    if total_len == 0:
        raw_chunks.append(b"")
    else:
        for offset in range(0, total_len, chunk_size):
            # Baseline bottleneck 2: per-byte copy loop to materialize chunk bytes
            slice_end = min(offset + chunk_size, total_len)
            chunk_buf = bytes([raw_copy[i] for i in range(offset, slice_end)])
            raw_chunks.append(chunk_buf)

    total_chunks = len(raw_chunks)
    ct_chunks: list[bytes] = []
    # Baseline bottleneck 3: quadratic bytes concatenation accumulating full stream for digest
    concatenated_ct = b""

    for idx, plain_chunk in enumerate(raw_chunks):
        # Baseline bottleneck 4: re-instantiates AESGCM key schedule per chunk
        aead = AESGCM(enc_key)
        nonce = _derive_chunk_nonce(base_nonce, idx)
        aad = _build_chunk_aad(session_id, idx, idx == total_chunks - 1)
        ct = aead.encrypt(nonce, plain_chunk, aad)
        ct_chunks.append(ct)
        concatenated_ct = concatenated_ct + ct

    ct_digest = hashlib.sha256(concatenated_ct).digest()
    mac = compute_manifest_hmac(mac_key, session_id, chunk_size, total_chunks, ct_digest)
    manifest = StreamManifest(
        session_id=session_id,
        chunk_size=chunk_size,
        total_chunks=total_chunks,
        ciphertext_digest=ct_digest,
        manifest_mac=mac,
    )
    return ct_chunks, manifest


def decrypt_and_verify_stream(
    enc_key: bytes,
    mac_key: bytes,
    base_nonce: bytes,
    ct_chunks: Sequence[bytes],
    manifest: StreamManifest,
) -> bytes:
    """Verify manifest HMAC, ciphertext digest, and decrypt all AES-256-GCM chunks."""
    if not verify_manifest_hmac(mac_key, manifest):
        raise ValueError("Manifest HMAC verification failed")
    if len(ct_chunks) != manifest.total_chunks:
        raise ValueError("Chunk count mismatch with manifest")

    # Baseline bottleneck 1: quadratic bytes concatenation for digest verification
    concatenated_ct = b""
    for chunk in ct_chunks:
        concatenated_ct = concatenated_ct + bytes(chunk)
    actual_digest = hashlib.sha256(concatenated_ct).digest()
    if not hmac.compare_digest(actual_digest, manifest.ciphertext_digest):
        raise ValueError("Ciphertext digest mismatch")

    # Baseline bottleneck 2: quadratic bytes concatenation for plaintext assembly + per-chunk AESGCM init
    output = b""
    total_chunks = len(ct_chunks)
    for idx, ct in enumerate(ct_chunks):
        aead = AESGCM(enc_key)
        nonce = _derive_chunk_nonce(base_nonce, idx)
        aad = _build_chunk_aad(manifest.session_id, idx, idx == total_chunks - 1)
        plain = aead.decrypt(nonce, ct, aad)
        output = output + plain
    return output
