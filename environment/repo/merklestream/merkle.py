"""RFC 6962 domain-separated Merkle Audit Tree (unoptimized baseline)."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def hash_leaf(data: bytes) -> bytes:
    """Compute RFC 6962 leaf digest: SHA256(0x00 || data)."""
    # Baseline bottleneck: concatenates fresh bytes copy before hashing
    return hashlib.sha256(LEAF_PREFIX + bytes(data)).digest()


def hash_node(left: bytes, right: bytes) -> bytes:
    """Compute RFC 6962 interior node digest: SHA256(0x01 || left || right)."""
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def largest_power_of_two_less_than(n: int) -> int:
    """Return largest power of two strictly less than n (RFC 6962 Section 2.1)."""
    if n <= 1:
        return 0
    return 1 << ((n - 1).bit_length() - 1)


def _mth_recursive(leaves: Sequence[bytes]) -> bytes:
    """Naive recursive RFC 6962 Merkle Tree Hash without memoization."""
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hash_leaf(leaves[0])
    k = largest_power_of_two_less_than(n)
    # Baseline bottleneck: copies sub-slices and recomputes full subtrees on every call
    left = _mth_recursive(list(leaves[:k]))
    right = _mth_recursive(list(leaves[k:]))
    return hash_node(left, right)


def _audit_path_recursive(index: int, leaves: Sequence[bytes]) -> list[bytes]:
    """Naive recursive RFC 6962 audit path (O(N) work per single proof!)."""
    n = len(leaves)
    if n <= 1:
        return []
    k = largest_power_of_two_less_than(n)
    if index < k:
        path = _audit_path_recursive(index, list(leaves[:k]))
        path.append(_mth_recursive(list(leaves[k:])))
        return path
    path = _audit_path_recursive(index - k, list(leaves[k:]))
    path.append(_mth_recursive(list(leaves[:k])))
    return path


class MerkleTree:
    """RFC 6962 Merkle Audit Tree storing leaves and generating inclusion proofs."""

    def __init__(self, leaves: Sequence[bytes]) -> None:
        # Baseline bottleneck: materializes domain-prefixed copies of every full leaf record in RAM
        self._leaves: list[bytes] = [LEAF_PREFIX + leaf for leaf in leaves]
        self._raw_leaves: list[bytes] = [buf[1:] for buf in self._leaves]
        self._root: bytes = _mth_recursive(self._raw_leaves)

    @property
    def leaf_count(self) -> int:
        return len(self._raw_leaves)

    @property
    def root(self) -> bytes:
        return self._root

    def inclusion_proof(self, index: int) -> list[bytes]:
        """Generate RFC 6962 inclusion proof sibling digests from leaf to root."""
        if index < 0 or index >= len(self._raw_leaves):
            raise IndexError(f"Leaf index {index} out of range [0, {len(self._raw_leaves)})")
        return _audit_path_recursive(index, self._raw_leaves)
