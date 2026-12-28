"""Bit-exact RFC 6962 Merkle Tree & Chunked AES-256-GCM functional/security tests."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from merklestream import (
    MerkleTree,
    batch_verify_proofs,
    decrypt_and_verify_stream,
    encrypt_stream_chunks,
    hash_leaf,
    hash_node,
    verify_inclusion_proof,
    verify_manifest_hmac,
)


def _reference_mth(leaves: list[bytes]) -> bytes:
    """Independent RFC 6962 Section 2.1 oracle for small trees."""
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hashlib.sha256(b"\x00" + leaves[0]).digest()
    k = 1 << ((n - 1).bit_length() - 1)
    return hashlib.sha256(b"\x01" + _reference_mth(leaves[:k]) + _reference_mth(leaves[k:])).digest()


def test_01_rfc6962_domain_separation() -> None:
    leaf = hash_leaf(b"abc")
    node = hash_node(b"a" * 32, b"b" * 32)
    assert leaf == hashlib.sha256(b"\x00abc").digest()
    assert node == hashlib.sha256(b"\x01" + b"a" * 32 + b"b" * 32).digest()
    # Second-preimage protection: leaf hash of concatenated digests != node hash
    assert hash_leaf(b"a" * 32 + b"b" * 32) != node


def test_02_empty_and_single_leaf_trees() -> None:
    empty = MerkleTree([])
    assert empty.root == hashlib.sha256(b"").digest()
    assert empty.leaf_count == 0

    single = MerkleTree([b"genesis"])
    assert single.root == hash_leaf(b"genesis")
    proof = single.inclusion_proof(0)
    assert proof == []
    assert verify_inclusion_proof(b"genesis", 0, 1, proof, single.root)
    assert not verify_inclusion_proof(b"tampered", 0, 1, proof, single.root)


@pytest.mark.parametrize("n", [2, 3, 5, 7, 8, 9, 13, 16, 17, 31, 32, 33, 64])
def test_03_rfc6962_non_power_of_two_roots_and_proofs(n: int) -> None:
    leaves = [f"leaf-{i}".encode() for i in range(n)]
    tree = MerkleTree(leaves)
    assert tree.root == _reference_mth(leaves)
    for idx in range(n):
        proof = tree.inclusion_proof(idx)
        assert verify_inclusion_proof(leaves[idx], idx, n, proof, tree.root)


def test_04_inclusion_proof_rejects_tampered_leaf_index_or_sibling() -> None:
    leaves = [f"entry-{i}".encode() for i in range(11)]
    tree = MerkleTree(leaves)
    proof = tree.inclusion_proof(4)
    assert verify_inclusion_proof(leaves[4], 4, 11, proof, tree.root)
    assert not verify_inclusion_proof(b"forged", 4, 11, proof, tree.root)
    assert not verify_inclusion_proof(leaves[4], 5, 11, proof, tree.root)
    tampered_proof = list(proof)
    tampered_proof[0] = bytes([tampered_proof[0][0] ^ 0xFF]) + tampered_proof[0][1:]
    assert not verify_inclusion_proof(leaves[4], 4, 11, tampered_proof, tree.root)


def test_05_inclusion_proof_index_bounds() -> None:
    tree = MerkleTree([b"a", b"b", b"c"])
    with pytest.raises(IndexError):
        tree.inclusion_proof(-1)
    with pytest.raises(IndexError):
        tree.inclusion_proof(3)
    assert not verify_inclusion_proof(b"a", -1, 3, [], tree.root)
    assert not verify_inclusion_proof(b"a", 3, 3, [], tree.root)


def test_06_batch_verify_proofs_pass_and_fail() -> None:
    leaves = [f"item-{i}".encode() for i in range(25)]
    tree = MerkleTree(leaves)
    items = [(leaves[i], i, tree.inclusion_proof(i)) for i in [0, 3, 7, 12, 24]]
    assert batch_verify_proofs(items, 25, tree.root)
    bad_items = list(items)
    bad_items[2] = (b"corrupted", 7, tree.inclusion_proof(7))
    assert not batch_verify_proofs(bad_items, 25, tree.root)


def test_07_aead_stream_roundtrip_and_empty_payload() -> None:
    enc_key = hashlib.sha256(b"k-enc-1").digest()
    mac_key = hashlib.sha256(b"k-mac-1").digest()
    nonce = b"123456789012"
    session = b"SESSION-A"

    for payload in [b"", b"short", b"X" * 100000]:
        chunks, manifest = encrypt_stream_chunks(
            enc_key, mac_key, session, nonce, payload, chunk_size=16384
        )
        assert verify_manifest_hmac(mac_key, manifest)
        plain = decrypt_and_verify_stream(enc_key, mac_key, nonce, chunks, manifest)
        assert plain == payload


def test_08_aead_stream_rejects_chunk_swap() -> None:
    enc_key = hashlib.sha256(b"k-enc-2").digest()
    mac_key = hashlib.sha256(b"k-mac-2").digest()
    nonce = b"abcdefghijkl"
    payload = b"A" * 4096 + b"B" * 4096 + b"C" * 1024
    chunks, manifest = encrypt_stream_chunks(
        enc_key, mac_key, b"SESS-SWAP", nonce, payload, chunk_size=4096
    )
    swapped = [chunks[1], chunks[0], chunks[2]]
    with pytest.raises(ValueError, match="digest mismatch"):
        decrypt_and_verify_stream(enc_key, mac_key, nonce, swapped, manifest)


def test_09_aead_stream_rejects_truncation() -> None:
    enc_key = hashlib.sha256(b"k-enc-3").digest()
    mac_key = hashlib.sha256(b"k-mac-3").digest()
    nonce = b"abcdefghijkl"
    payload = b"Z" * 10000
    chunks, manifest = encrypt_stream_chunks(
        enc_key, mac_key, b"SESS-TRUNC", nonce, payload, chunk_size=4096
    )
    with pytest.raises(ValueError, match="Chunk count mismatch"):
        decrypt_and_verify_stream(enc_key, mac_key, nonce, chunks[:-1], manifest)


def test_10_aead_stream_rejects_forged_manifest_hmac() -> None:
    enc_key = hashlib.sha256(b"k-enc-4").digest()
    mac_key = hashlib.sha256(b"k-mac-4").digest()
    wrong_mac_key = hashlib.sha256(b"k-mac-wrong").digest()
    nonce = b"abcdefghijkl"
    chunks, manifest = encrypt_stream_chunks(
        enc_key, mac_key, b"SESS-HMAC", nonce, b"hello world" * 100, chunk_size=256
    )
    assert not verify_manifest_hmac(wrong_mac_key, manifest)
    with pytest.raises(ValueError, match="Manifest HMAC"):
        decrypt_and_verify_stream(enc_key, wrong_mac_key, nonce, chunks, manifest)


def test_11_aead_stream_rejects_corrupted_ciphertext_with_recomputed_manifest() -> None:
    enc_key = hashlib.sha256(b"k-enc-5").digest()
    mac_key = hashlib.sha256(b"k-mac-5").digest()
    nonce = b"abcdefghijkl"
    chunks, manifest = encrypt_stream_chunks(
        enc_key, mac_key, b"SESS-TAG", nonce, b"secret-data-block" * 300, chunk_size=1024
    )
    # Tamper ciphertext AND re-sign manifest with mac_key -> AES-GCM tag MUST still reject!
    bad_chunk = bytes([chunks[0][0] ^ 0x01]) + chunks[0][1:]
    bad_chunks = [bad_chunk, *chunks[1:]]
    new_digest = hashlib.sha256(b"".join(bad_chunks)).digest()
    from merklestream.batch_aead import StreamManifest, compute_manifest_hmac

    forged_manifest = StreamManifest(
        session_id=manifest.session_id,
        chunk_size=manifest.chunk_size,
        total_chunks=manifest.total_chunks,
        ciphertext_digest=new_digest,
        manifest_mac=compute_manifest_hmac(
            mac_key, manifest.session_id, manifest.chunk_size, manifest.total_chunks, new_digest
        ),
    )
    with pytest.raises(InvalidTag):
        decrypt_and_verify_stream(enc_key, mac_key, nonce, bad_chunks, forged_manifest)


def test_12_aead_key_and_nonce_validation() -> None:
    with pytest.raises(ValueError):
        encrypt_stream_chunks(b"short", b"m" * 32, b"S", b"n" * 12, b"abc")
    with pytest.raises(ValueError):
        encrypt_stream_chunks(b"k" * 32, b"m" * 32, b"S", b"short", b"abc")
    with pytest.raises(ValueError):
        encrypt_stream_chunks(b"k" * 32, b"m" * 32, b"S", b"n" * 12, b"abc", chunk_size=0)
