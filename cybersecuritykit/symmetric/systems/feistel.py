"""Feistel networks, after Lucifer (1973).

H. Feistel, "Cryptography and computer privacy", *Scientific American*
228(5), 15-23 (1973), described IBM's Lucifer: split the block into halves
and repeat

.. math::

    (L_{i+1}, R_{i+1}) = (R_i,\\; L_i \\oplus F(R_i, K_i)).

Each round is invertible whatever :math:`F` is, because
:math:`L_i = R_{i+1} \\oplus F(L_{i+1}, K_i)`, so decryption is the same
network with the round keys reversed. DES is the best-known Feistel cipher.

The round function here is a toy: XOR the key, push every nibble through
:data:`~cybersecuritykit.symmetric.systems.spn.HEYS_SBOX`, and rotate left by three bits.
It is a bijection of the half block for each key, which makes a round key
recoverable from one input-output pair of :math:`F`
(:func:`feistel_round_key`), the step the slide attack needs.
The output is :math:`(L_r, R_r)`, without undoing the last swap, so that
every round is literally the same map when the round keys are equal.
"""

import random
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.symmetric.core.base import BlockCipher
from cybersecuritykit.symmetric.systems.spn import HEYS_SBOX
from cybersecuritykit.symmetric.utils.words import block_cipher, check_word, check_words

__all__ = [
    "feistel_cipher",
    "feistel_decrypt",
    "feistel_encrypt",
    "feistel_round_function",
    "feistel_round_key",
    "feistel_round_keys",
]

_INVERSE = tuple(HEYS_SBOX.index(y) for y in range(16))
_ROTATION = 3


def check_half_bits(half_bits: int) -> int:
    """Return ``half_bits`` after checking it is a multiple of 4 from 4 to 32."""
    _validation.integer(half_bits, "half_bits", minimum=4)
    if half_bits % 4 or half_bits > 32:
        raise ValueError("half_bits must be a multiple of 4 between 4 and 32")
    return half_bits


def _substitute(x: int, half_bits: int, table: Sequence[int]) -> int:
    out = 0
    for shift in range(0, half_bits, 4):
        out |= table[(x >> shift) & 0xF] << shift
    return out


def feistel_round_function(x: int, key: int, half_bits: int = 16) -> int:
    """The toy round function :math:`F(x, k) = \\mathrm{rotl}_3(S(x \\oplus k))`.

    Parameters
    ----------
    x : int
        Half block.
    key : int
        Round key, as wide as the half block.
    half_bits : int, optional
        Half-block width, a multiple of 4 from 4 to 32.

    Returns
    -------
    int

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> hex(symmetric.feistel_round_function(0x5A, 0x5A, 8))
    '0x77'
    """
    check_half_bits(half_bits)
    check_word(x, half_bits, "half block")
    check_word(key, half_bits, "round key")
    y = _substitute(x ^ key, half_bits, HEYS_SBOX)
    mask = (1 << half_bits) - 1
    return ((y << _ROTATION) | (y >> (half_bits - _ROTATION))) & mask


def feistel_round_key(x: int, y: int, half_bits: int = 16) -> int:
    """Recover :math:`k` from :math:`y = F(x, k)` by inverting the rotation and the S-boxes.

    Parameters
    ----------
    x : int
        Input half block.
    y : int
        Output of :func:`feistel_round_function`.
    half_bits : int, optional
        Half-block width.

    Returns
    -------
    int

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> hex(symmetric.feistel_round_key(0x5A, 0x77, 8))
    '0x5a'
    """
    check_half_bits(half_bits)
    check_word(x, half_bits, "half block")
    check_word(y, half_bits, "round key output")
    mask = (1 << half_bits) - 1
    z = ((y >> _ROTATION) | (y << (half_bits - _ROTATION))) & mask
    return _substitute(z, half_bits, _INVERSE) ^ x


def _rounds(block: int, keys: Sequence[int], half_bits: int, reverse: bool) -> int:
    check_half_bits(half_bits)
    check_word(block, 2 * half_bits, "block")
    keys = check_words(keys, half_bits, "round key", 1)
    mask = (1 << half_bits) - 1
    left, right = block >> half_bits, block & mask
    if reverse:
        for k in reversed(keys):
            left, right = right ^ feistel_round_function(left, k, half_bits), left
    else:
        for k in keys:
            left, right = right, left ^ feistel_round_function(right, k, half_bits)
    return (left << half_bits) | right


def feistel_encrypt(block: int, round_keys: Sequence[int], half_bits: int = 16) -> int:
    """Encrypt a :math:`2h`-bit block, one round per round key.

    Parameters
    ----------
    block : int
        Plaintext :math:`(L_0, R_0)` as one integer, :math:`L_0` in the high half.
    round_keys : sequence of int
        At least one :math:`h`-bit round key.
    half_bits : int, optional
        Half-block width :math:`h`.

    Returns
    -------
    int
        :math:`(L_r, R_r)`.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> hex(symmetric.feistel_encrypt(0x125A, (0x5A,), 8))
    '0x5a65'
    """
    return _rounds(block, round_keys, half_bits, reverse=False)


def feistel_decrypt(block: int, round_keys: Sequence[int], half_bits: int = 16) -> int:
    """Invert :func:`feistel_encrypt` by running the rounds backwards.

    Parameters
    ----------
    block : int
        Ciphertext block.
    round_keys : sequence of int
        The round keys used to encrypt, in encryption order.
    half_bits : int, optional
        Half-block width.

    Returns
    -------
    int

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> hex(symmetric.feistel_decrypt(0x5A65, (0x5A,), 8))
    '0x125a'
    """
    return _rounds(block, round_keys, half_bits, reverse=True)


def feistel_round_keys(
    rounds: int = 16, half_bits: int = 16, seed: int = DEFAULT_SEED
) -> tuple[int, ...]:
    """Draw independent random round keys.

    Parameters
    ----------
    rounds : int, optional
        Number of rounds, at least 1.
    half_bits : int, optional
        Half-block width.
    seed : int, optional
        Seed of the draw.

    Returns
    -------
    tuple of int

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> len(symmetric.feistel_round_keys(8, 12))
    8
    """
    _validation.integer(rounds, "rounds", minimum=1)
    check_half_bits(half_bits)
    _validation.seed(seed)
    rng = random.Random(seed)
    return tuple(rng.getrandbits(half_bits) for _ in range(rounds))


def feistel_cipher(round_keys: Sequence[int], half_bits: int = 16) -> BlockCipher:
    """The toy Feistel cipher as a block cipher on :math:`2h/8` bytes.

    The result is a :class:`~cybersecuritykit.symmetric.core.base.BlockCipher`.

    Parameters
    ----------
    round_keys : sequence of int
        Round keys, at least one.
    half_bits : int, optional
        Half-block width; :math:`2h` must be a multiple of 8.

    Returns
    -------
    BlockCipher

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> cipher = symmetric.feistel_cipher(symmetric.feistel_round_keys(8, 12), 12)
    >>> cipher.block_size, cipher.decrypt(cipher.encrypt(b"abc"))
    (3, b'abc')
    """
    check_half_bits(half_bits)
    keys = check_words(round_keys, half_bits, "round key", 1)
    return block_cipher(
        f"toy Feistel ({len(keys)} rounds, {2 * half_bits}-bit block)",
        half_bits // 4,
        lambda x: feistel_encrypt(x, keys, half_bits),
        lambda x: feistel_decrypt(x, keys, half_bits),
    )
