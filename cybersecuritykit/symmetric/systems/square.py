"""The Square (integral) attack on reduced AES (1997).

J. Daemen, L. Knudsen and V. Rijmen, "The block cipher Square",
*Fast Software Encryption 1997*, LNCS 1267, 149-165,
https://doi.org/10.1007/BFb0052343. Take a delta-set: 256 plaintexts that
take every value in one byte and are constant elsewhere. Through three
AES rounds every byte of the state stays either constant or a permutation,
until the third MixColumns leaves bytes that are merely balanced:

.. math::

    \\bigoplus_{v=0}^{255} x^{(3)}_{j}(v) = 0 \\qquad \\text{for every byte } j.

Against four rounds (the last without MixColumns), guess one byte
:math:`k` of the last round key, undo that byte's AddRoundKey and SubBytes
for all 256 ciphertexts, and keep :math:`k` when the XOR is zero. A wrong
guess survives with probability :math:`2^{-8}`, so two or three
delta-sets leave one guess per byte, and inverting the key schedule turns
the fourth round key into the master key.
"""

import random
from collections.abc import Callable, Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.symmetric.core.base import SquareAttackResult
from cybersecuritykit.symmetric.systems.aes import AES_INV_SBOX, aes_master_key

__all__ = ["integral_sums", "square_attack"]


def integral_sums(texts: Sequence[bytes]) -> bytes:
    """Bytewise XOR of a set of equal-length texts.

    Parameters
    ----------
    texts : sequence of bytes

    Returns
    -------
    bytes
        All zeros when the set is balanced in every byte.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> symmetric.integral_sums([bytes([v, 7]) for v in range(256)])
    b'\\x00\\x00'
    """
    blocks = tuple(texts)
    if not blocks:
        raise ValueError("need at least one text")
    total = bytearray(len(blocks[0]))
    for block in blocks:
        _validation.byte_string(block, "text")
        if len(block) != len(total):
            raise ValueError("texts must all have the same length")
        for j, byte in enumerate(block):
            total[j] ^= byte
    return bytes(total)


def square_attack(
    encrypt: Callable[[bytes], bytes], delta_sets: int = 3, seed: int = DEFAULT_SEED
) -> SquareAttackResult:
    """Recover the key of 4-round AES-128 from chosen-plaintext delta-sets.

    Parameters
    ----------
    encrypt : callable
        Chosen-plaintext oracle for 16-byte blocks, e.g.
        ``lambda b: aes_encrypt(b, key, rounds=4)``.
    delta_sets : int, optional
        Number of delta-sets (256 chosen plaintexts each).
    seed : int, optional
        Seed of the constant bytes of each delta-set.

    Returns
    -------
    SquareAttackResult
        ``key`` and ``round_key`` are ``None`` while any byte still has
        more than one candidate.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> key = bytes(range(16))
    >>> result = symmetric.square_attack(lambda b: symmetric.aes_encrypt(b, key, rounds=4))
    >>> result.key == key
    True
    """
    _validation.integer(delta_sets, "delta_sets", minimum=1)
    _validation.seed(seed)
    rng = random.Random(seed)
    survivors = [set(range(256)) for _ in range(16)]
    for _ in range(delta_sets):
        rest = rng.randbytes(15)
        texts = [encrypt(bytes([v]) + rest) for v in range(256)]
        for j in range(16):
            survivors[j] = {
                k for k in survivors[j] if not _balanced_sum(texts, j, k)
            }
    candidates = tuple(len(s) for s in survivors)
    if any(c != 1 for c in candidates):
        return SquareAttackResult(None, None, candidates, delta_sets)
    round_key = bytes(next(iter(s)) for s in survivors)
    return SquareAttackResult(aes_master_key(round_key, 4), round_key, candidates, delta_sets)


def _balanced_sum(texts: Sequence[bytes], j: int, k: int) -> int:
    total = 0
    for text in texts:
        total ^= AES_INV_SBOX[text[j] ^ k]
    return total
