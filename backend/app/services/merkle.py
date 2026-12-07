"""Merkle trees compatible with OpenZeppelin's MerkleProof (used by AuditLedger.verifyBatchEntry).

  - Pairs are hashed in sorted order: keccak256(min(a, b) || max(a, b)), so a proof is just the
    list of sibling hashes, with no left/right flags.
  - Leaves are hashed twice (keccak256(keccak256(data))), as OpenZeppelin's StandardMerkleTree does,
    so a 64-byte internal node can never be passed off as a leaf (second-preimage attack).
  - A node without a sibling (odd count) moves up unchanged; its proof simply has no entry there.
"""
from web3 import Web3


def _b(h: str) -> bytes:
    return bytes.fromhex(h[2:] if h.startswith("0x") else h)


def _hex(b: bytes) -> str:
    return "0x" + b.hex()


def hash_pair(a: str, b: str) -> str:
    x, y = sorted((_b(a), _b(b)))
    return _hex(Web3.keccak(x + y))


def leaf_hash(types: list[str], values: list) -> str:
    """Double-hashed leaf over the ABI-packed fields."""
    inner = Web3.solidity_keccak(types, values)
    return _hex(Web3.keccak(inner))


def build(leaves: list[str]) -> list[list[str]]:
    """All levels, from the leaves up to [root]."""
    if not leaves:
        raise ValueError("cannot build a Merkle tree without leaves")
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        level = levels[-1]
        levels.append([hash_pair(level[i], level[i + 1]) if i + 1 < len(level) else level[i]
                       for i in range(0, len(level), 2)])
    return levels


def root(levels: list[list[str]]) -> str:
    return levels[-1][0]


def proof(levels: list[list[str]], index: int) -> list[str]:
    path = []
    for level in levels[:-1]:
        sibling = index ^ 1
        if sibling < len(level):
            path.append(level[sibling])
        index //= 2
    return path


def verify(leaf: str, path: list[str], expected_root: str) -> bool:
    """Same algorithm as MerkleProof.verify on-chain."""
    node = leaf
    for sibling in path:
        node = hash_pair(node, sibling)
    return node.lower() == expected_root.lower()
