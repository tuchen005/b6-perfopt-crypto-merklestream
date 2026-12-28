"""RFC 6962 Merkle inclusion proof verification (unoptimized baseline)."""

from __future__ import annotations

import hmac
from collections.abc import Sequence

from .merkle import hash_leaf, hash_node


def verify_inclusion_proof(
    leaf_data: bytes,
    leaf_index: int,
    tree_size: int,
    proof: Sequence[bytes],
    expected_root: bytes,
) -> bool:
    """Verify an RFC 6962 inclusion proof using constant-time digest comparison."""
    if tree_size <= 0 or leaf_index < 0 or leaf_index >= tree_size:
        return False
    if tree_size == 1:
        if len(proof) != 0:
            return False
        return hmac.compare_digest(hash_leaf(leaf_data), expected_root)

    # Baseline bottleneck: repeated hex encode/decode and intermediate copies per proof step
    cur_hex = hash_leaf(leaf_data).hex()
    fn = leaf_index
    sn = tree_size - 1

    for sibling in proof:
        if sn == 0:
            return False
        sib_bytes = bytes.fromhex(sibling.hex())
        cur_bytes = bytes.fromhex(cur_hex)
        if (fn & 1) == 1 or fn == sn:
            cur_hex = hash_node(sib_bytes, cur_bytes).hex()
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            cur_hex = hash_node(cur_bytes, sib_bytes).hex()
        fn >>= 1
        sn >>= 1

    if sn != 0:
        return False
    return hmac.compare_digest(bytes.fromhex(cur_hex), expected_root)


def batch_verify_proofs(
    items: Sequence[tuple[bytes, int, Sequence[bytes]]],
    tree_size: int,
    expected_root: bytes,
) -> bool:
    """Verify a batch of (leaf_data, leaf_index, proof) tuples against expected_root."""
    # Baseline bottleneck: materializes full copied proof lists before verifying
    copied_items = [(bytes(d), idx, [bytes(s) for s in p]) for d, idx, p in items]
    for leaf_data, leaf_index, proof in copied_items:
        if not verify_inclusion_proof(leaf_data, leaf_index, tree_size, proof, expected_root):
            return False
    return True
