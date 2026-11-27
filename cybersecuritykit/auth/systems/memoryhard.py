"""Memory-hard password hashing and the time-memory trade-off (Argon2, 2015).

A. Biryukov, D. Dinu and D. Khovratovich, "Argon2: new generation of
memory-hard functions for password hashing and other applications", *IEEE
EuroS&P 2016*, pp. 292-302; winner of the Password Hashing Competition in
2015 and standardized as RFC 9106. Argon2 fills a large array of blocks,
each computed from the previous block and an earlier one, so that an
attacker who stores fewer blocks must recompute the missing ones, paying
extra time for every byte of memory saved. The toy follows Argon2i's
data-independent addressing on one lane with SHA-256 blocks, and measures the
recomputation penalty of storing only every :math:`k`-th block. scrypt, the
first memory-hard key derivation function, is taught in blockchainkit.
"""

import hashlib
import random

from cybersecuritykit import _validation
from cybersecuritykit.auth.core.base import MemoryHardHash, TradeoffCost

__all__ = ["memory_hard_hash", "tradeoff_attack"]


def memory_hard_hash(password: str, salt: bytes, memory_blocks: int) -> MemoryHardHash:
    """Fill ``memory_blocks`` blocks and return the last one.

    .. math::

       B_0 = H(0 \\| k \\| s), \\quad B_1 = H(1 \\| k \\| s), \\quad
       B_j = H(B_{j-1} \\| B_{\\phi(j)}), \\quad 0 \\le \\phi(j) < j - 1

    where the reference :math:`\\phi(j)` depends on the salt only, as in
    Argon2i, so it leaks nothing about the password through memory access.

    Parameters
    ----------
    password : str
        The password :math:`k`.
    salt : bytes
        A non-empty salt :math:`s`.
    memory_blocks : int
        Blocks to fill, at least 3.

    Returns
    -------
    MemoryHardHash
        The digest and the reference of every block.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.memory_hard_hash("kabo", b"salt", 5).references[:2]
    (-1, -1)
    """
    if type(password) is not str:
        raise TypeError("password must be a string")
    _validation.byte_string(salt, "salt", allow_empty=False)
    _validation.integer(memory_blocks, "memory_blocks", minimum=3)
    rng = random.Random(int.from_bytes(hashlib.sha256(salt).digest(), "big"))
    key = password.encode()
    blocks = [hashlib.sha256(bytes([i]) + key + salt).digest() for i in (0, 1)]
    references = [-1, -1]
    for j in range(2, memory_blocks):
        ref = rng.randrange(j - 1)
        references.append(ref)
        blocks.append(hashlib.sha256(blocks[j - 1] + blocks[ref]).digest())
    return MemoryHardHash(blocks[-1], memory_blocks, tuple(references))


def tradeoff_attack(result: MemoryHardHash, *, stored_every: int) -> TradeoffCost:
    """Count the hashes needed to recompute a hash while storing every ``k``-th block.

    A missing block :math:`i` costs
    :math:`r(i) = 1 + r(i-1) + r(\\phi(i))`, with :math:`r = 0` for a stored
    block. The pass computes every block once, in order, keeping the previous
    one at hand, and pays :math:`r(\\phi(j))` whenever the referenced block was
    not stored.

    Parameters
    ----------
    result : MemoryHardHash
        A hash whose reference pattern the attacker knows (it depends on the salt only).
    stored_every : int
        Keep blocks whose index is a multiple of this, at least 1.

    Returns
    -------
    TradeoffCost
        Blocks stored and hashes spent.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> result = auth.memory_hard_hash("kabo", b"salt", 64)
    >>> auth.tradeoff_attack(result, stored_every=1).penalty
    1.0
    """
    _validation.integer(stored_every, "stored_every", minimum=1)
    refs = result.references
    stored = [i % stored_every == 0 for i in range(result.memory_blocks)]
    recompute: list[int] = []
    for i, ref in enumerate(refs):
        if stored[i]:
            recompute.append(0)
        elif i < 2:
            recompute.append(1)
        else:
            recompute.append(1 + recompute[i - 1] + recompute[ref])
    hashes = 2 + sum(1 + recompute[ref] for ref in refs[2:])
    return TradeoffCost(result.memory_blocks, sum(stored), hashes)
