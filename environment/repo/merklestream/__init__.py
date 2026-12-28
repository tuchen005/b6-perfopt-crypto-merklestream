"""MerkleStream — RFC 6962 Merkle Audit Trees & Streaming Chunked AES-256-GCM."""

from .audit_proof import batch_verify_proofs, verify_inclusion_proof
from .batch_aead import (
    StreamManifest,
    compute_manifest_hmac,
    decrypt_and_verify_stream,
    encrypt_stream_chunks,
    verify_manifest_hmac,
)
from .merkle import MerkleTree, hash_leaf, hash_node

__all__ = [
    "MerkleTree",
    "StreamManifest",
    "batch_verify_proofs",
    "compute_manifest_hmac",
    "decrypt_and_verify_stream",
    "encrypt_stream_chunks",
    "hash_leaf",
    "hash_node",
    "verify_inclusion_proof",
    "verify_manifest_hmac",
]
