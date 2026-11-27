"""Shannon's confusion and diffusion as a toy substitution-permutation network (1949).

C. E. Shannon, "Communication theory of secrecy systems", *Bell System
Technical Journal* 28(4), 656-715 (1949), proposed building a strong cipher
by alternating a weak nonlinear *confusion* step with a linear *diffusion*
step. This module implements the 16-bit SPN from H. M. Heys, "A tutorial on
linear and differential cryptanalysis", *Cryptologia* 26(3), 189-221 (2002):
four 4-bit S-boxes (the first row of DES's S1), a bit transposition that
sends bit :math:`i` of S-box :math:`j` to bit :math:`j` of S-box :math:`i`,
and a round key XORed before every S layer and once after the last.

With round keys :math:`K_1, \\dots, K_{R+1}` the cipher runs :math:`R - 1`
full rounds (key, S, P), then a last round (key, S, key) without the
permutation, which would not add security. Heys uses :math:`R = 4`.

The differential and linear attacks in this package target this cipher, and
other subpackages import it as a small, fast victim.
"""

import functools
import random
from collections.abc import Callable, Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.symmetric.core.base import AvalancheResult, BlockCipher
from cybersecuritykit.symmetric.utils.words import (
    block_cipher,
    check_word,
    check_words,
    rotate_left,
)

__all__ = [
    "HEYS_SBOX",
    "avalanche",
    "spn_cipher",
    "spn_decrypt",
    "spn_encrypt",
    "spn_key_schedule",
    "spn_permute",
    "spn_round_keys",
    "spn_substitute",
]

HEYS_SBOX: tuple[int, ...] = (14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7)
"""The 4-bit S-box of Heys's tutorial, mapping input :math:`x` to ``HEYS_SBOX[x]``."""

_HEYS_INVERSE = tuple(HEYS_SBOX.index(y) for y in range(16))
_BITS = 16


@functools.cache
def _tables() -> tuple[tuple[int, ...], tuple[int, ...], tuple[int, ...]]:
    """Whole-block substitution, inverse substitution and permutation tables."""
    sub = [0] * (1 << _BITS)
    inv = [0] * (1 << _BITS)
    perm = [0] * (1 << _BITS)
    for x in range(1 << _BITS):
        s = t = p = 0
        for j in range(4):
            shift = 12 - 4 * j
            nibble = (x >> shift) & 0xF
            s |= HEYS_SBOX[nibble] << shift
            t |= _HEYS_INVERSE[nibble] << shift
        for i in range(_BITS):
            if x >> (_BITS - 1 - i) & 1:
                p |= 1 << (_BITS - 1 - (4 * (i % 4) + i // 4))
        sub[x], inv[x], perm[x] = s, t, p
    return tuple(sub), tuple(inv), tuple(perm)


def spn_substitute(block: int, inverse: bool = False) -> int:
    """Apply the four S-boxes (or their inverses) to a 16-bit block.

    Parameters
    ----------
    block : int
        16-bit block.
    inverse : bool, optional
        Apply the inverse S-box instead.

    Returns
    -------
    int

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> hex(symmetric.spn_substitute(0x0000))
    '0xeeee'
    """
    check_word(block, _BITS, "block")
    return _tables()[1 if inverse else 0][block]


def spn_permute(block: int) -> int:
    """Apply Heys's bit transposition, which is its own inverse.

    Parameters
    ----------
    block : int
        16-bit block.

    Returns
    -------
    int

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> hex(symmetric.spn_permute(0xEEEE))
    '0xfff0'
    """
    check_word(block, _BITS, "block")
    return _tables()[2][block]


def spn_encrypt(block: int, round_keys: Sequence[int]) -> int:
    """Encrypt a 16-bit block under :math:`R + 1` round keys.

    Parameters
    ----------
    block : int
        Plaintext block in :math:`[0, 2^{16})`.
    round_keys : sequence of int
        At least two 16-bit round keys; ``len(round_keys) - 1`` rounds.

    Returns
    -------
    int
        The ciphertext block.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> hex(symmetric.spn_encrypt(0x0000, (0, 0, 0)))
    '0x777e'
    """
    check_word(block, _BITS, "block")
    keys = check_words(round_keys, _BITS, "round key", 2)
    sub, _, perm = _tables()
    x = block
    for k in keys[:-2]:
        x = perm[sub[x ^ k]]
    return sub[x ^ keys[-2]] ^ keys[-1]


def spn_decrypt(block: int, round_keys: Sequence[int]) -> int:
    """Invert :func:`spn_encrypt`.

    Parameters
    ----------
    block : int
        Ciphertext block in :math:`[0, 2^{16})`.
    round_keys : sequence of int
        The round keys used to encrypt.

    Returns
    -------
    int
        The plaintext block.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> hex(symmetric.spn_decrypt(0x777E, (0, 0, 0)))
    '0x0'
    """
    check_word(block, _BITS, "block")
    keys = check_words(round_keys, _BITS, "round key", 2)
    _, inv, perm = _tables()
    x = inv[block ^ keys[-1]] ^ keys[-2]
    for k in reversed(keys[:-2]):
        x = inv[perm[x]] ^ k
    return x


def spn_round_keys(rounds: int = 4, seed: int = DEFAULT_SEED) -> tuple[int, ...]:
    """Draw :math:`R + 1` independent random 16-bit round keys, as Heys assumes.

    Parameters
    ----------
    rounds : int, optional
        Number of rounds :math:`R`, at least 1.
    seed : int, optional
        Seed of the key draw.

    Returns
    -------
    tuple of int

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> len(symmetric.spn_round_keys(4))
    5
    """
    _validation.integer(rounds, "rounds", minimum=1)
    _validation.seed(seed)
    rng = random.Random(seed)
    return tuple(rng.getrandbits(_BITS) for _ in range(rounds + 1))


def spn_key_schedule(key: int, rounds: int = 4) -> tuple[int, ...]:
    """Derive round keys from one 16-bit master key by rotating it a nibble each round.

    Heys's tutorial uses independent round keys; this schedule is a toy one
    so that the cipher has a single small key for exhaustive and
    time-memory attacks.

    Parameters
    ----------
    key : int
        16-bit master key.
    rounds : int, optional
        Number of rounds :math:`R`, at least 1.

    Returns
    -------
    tuple of int
        :math:`K_i = \\mathrm{rotl}(K, 4i)` for :math:`i = 0, \\dots, R`.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> [hex(k) for k in symmetric.spn_key_schedule(0x1234, rounds=2)]
    ['0x1234', '0x2341', '0x3412']
    """
    check_word(key, _BITS, "key")
    _validation.integer(rounds, "rounds", minimum=1)
    return tuple(rotate_left(key, 4 * i, _BITS) for i in range(rounds + 1))


def spn_cipher(key: int, rounds: int = 4) -> BlockCipher:
    """The SPN under :func:`spn_key_schedule`, as a block cipher on 2-byte blocks.

    The result is a :class:`~cybersecuritykit.symmetric.core.base.BlockCipher`.

    Parameters
    ----------
    key : int
        16-bit master key.
    rounds : int, optional
        Number of rounds.

    Returns
    -------
    BlockCipher

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> cipher = symmetric.spn_cipher(0xBEEF)
    >>> cipher.decrypt(cipher.encrypt(b"hi"))
    b'hi'
    """
    keys = spn_key_schedule(key, rounds)
    return block_cipher(
        f"Heys SPN ({rounds} rounds)",
        2,
        lambda x: spn_encrypt(x, keys),
        lambda x: spn_decrypt(x, keys),
    )


def avalanche(
    encrypt: Callable[[int], int],
    block_bits: int,
    samples: int = 1000,
    seed: int = DEFAULT_SEED,
) -> AvalancheResult:
    """Measure diffusion: flip each input bit of random blocks and count output flips.

    Parameters
    ----------
    encrypt : callable
        Maps a ``block_bits``-bit ``int`` to a ``block_bits``-bit ``int``.
    block_bits : int
        Block width, at least 1.
    samples : int, optional
        Random blocks per input bit, at least 1.
    seed : int, optional
        Seed of the random blocks.

    Returns
    -------
    AvalancheResult

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> keys = symmetric.spn_round_keys(4)
    >>> result = symmetric.avalanche(lambda x: symmetric.spn_encrypt(x, keys), 16, 100)
    >>> 7 < result.mean_flipped < 9
    True
    """
    _validation.integer(block_bits, "block_bits", minimum=1)
    _validation.integer(samples, "samples", minimum=1)
    _validation.seed(seed)
    rng = random.Random(seed)
    counts = [[0] * block_bits for _ in range(block_bits)]
    total = 0
    for _ in range(samples):
        x = rng.getrandbits(block_bits)
        y = encrypt(x)
        for i in range(block_bits):
            diff = y ^ encrypt(x ^ (1 << (block_bits - 1 - i)))
            total += diff.bit_count()
            row = counts[i]
            for j in range(block_bits):
                row[j] += diff >> (block_bits - 1 - j) & 1
    probabilities = tuple(tuple(c / samples for c in row) for row in counts)
    return AvalancheResult(block_bits, samples, probabilities, total / (samples * block_bits))
