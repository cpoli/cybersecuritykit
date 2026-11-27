"""The Data Encryption Standard (1977).

National Bureau of Standards, *Data Encryption Standard*, FIPS PUB 46
(January 15, 1977). DES is a 16-round Feistel cipher on 64-bit blocks with
a 56-bit key (the other 8 bits are parity). Each round expands the right
half to 48 bits, XORs a 48-bit subkey, feeds eight 6-to-4-bit S-boxes and
permutes the result:

.. math::

    F(R, K_i) = P\\bigl(S_1 \\dots S_8\\bigl(E(R) \\oplus K_i\\bigr)\\bigr).

An initial permutation and its inverse wrap the rounds; they cost hardware
nothing and add no security. This is the full cipher, checked against the
FIPS 81 and NIST SP 800-17 vectors, with an optional reduced number of
rounds for the attacks. Bits are numbered 1 to 64 from the most significant,
as in the standard. Pure Python: about ten thousand blocks a second.
"""

from cybersecuritykit import _validation
from cybersecuritykit.symmetric.core.base import BlockCipher
from cybersecuritykit.symmetric.utils.words import block_cipher, check_word

__all__ = ["DES_SBOXES", "des_cipher", "des_decrypt", "des_encrypt", "des_key_schedule"]

_IP = (
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
)  # fmt: skip
_FP = tuple(_IP.index(i) + 1 for i in range(1, 65))
_E = (
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
)  # fmt: skip
_P = (
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
)  # fmt: skip
_PC1 = (
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
)  # fmt: skip
_PC2 = (
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4,
    26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40,
    51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
)  # fmt: skip
_SHIFTS = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)

DES_SBOXES: tuple[tuple[tuple[int, ...], ...], ...] = (
    (
        (14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7),
        (0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8),
        (4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0),
        (15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13),
    ),
    (
        (15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10),
        (3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5),
        (0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15),
        (13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9),
    ),
    (
        (10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8),
        (13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1),
        (13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7),
        (1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12),
    ),
    (
        (7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15),
        (13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9),
        (10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4),
        (3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14),
    ),
    (
        (2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9),
        (14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6),
        (4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14),
        (11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3),
    ),
    (
        (12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11),
        (10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8),
        (9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6),
        (4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13),
    ),
    (
        (4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1),
        (13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6),
        (1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2),
        (6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12),
    ),
    (
        (13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7),
        (1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2),
        (7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8),
        (2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11),
    ),
)
"""The eight DES S-boxes, indexed ``DES_SBOXES[i][row][column]``.

The row comes from the outer two input bits.
"""


def _permute(value: int, table: tuple[int, ...], width: int) -> int:
    out = 0
    for position in table:
        out = (out << 1) | (value >> (width - position) & 1)
    return out


def _f(right: int, subkey: int) -> int:
    x = _permute(right, _E, 32) ^ subkey
    out = 0
    for i, box in enumerate(DES_SBOXES):
        six = x >> (42 - 6 * i) & 0x3F
        out = (out << 4) | box[(six >> 4 & 2) | (six & 1)][six >> 1 & 0xF]
    return _permute(out, _P, 32)


def _check_rounds(rounds: int) -> None:
    _validation.integer(rounds, "rounds", minimum=1)
    if rounds > 16:
        raise ValueError("rounds must be between 1 and 16")


def des_key_schedule(key: int, rounds: int = 16) -> tuple[int, ...]:
    """The 48-bit subkeys :math:`K_1, \\dots, K_r` of a 64-bit key (parity bits ignored).

    Parameters
    ----------
    key : int
        64-bit key.
    rounds : int, optional
        Number of subkeys, 1 to 16.

    Returns
    -------
    tuple of int

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> hex(symmetric.des_key_schedule(0x133457799BBCDFF1)[0])
    '0x1b02effc7072'
    """
    check_word(key, 64, "key")
    _check_rounds(rounds)
    cd = _permute(key, _PC1, 64)
    c, d = cd >> 28, cd & 0xFFFFFFF
    subkeys = []
    for shift in _SHIFTS[:rounds]:
        c = ((c << shift) | (c >> (28 - shift))) & 0xFFFFFFF
        d = ((d << shift) | (d >> (28 - shift))) & 0xFFFFFFF
        subkeys.append(_permute((c << 28) | d, _PC2, 56))
    return tuple(subkeys)


def _crypt(block: int, key: int, rounds: int, decrypt: bool) -> int:
    check_word(block, 64, "block")
    subkeys = des_key_schedule(key, rounds)
    if decrypt:
        subkeys = subkeys[::-1]
    x = _permute(block, _IP, 64)
    left, right = x >> 32, x & 0xFFFFFFFF
    for k in subkeys:
        left, right = right, left ^ _f(right, k)
    return _permute((right << 32) | left, _FP, 64)


def des_encrypt(block: int, key: int, rounds: int = 16) -> int:
    """Encrypt one 64-bit block.

    Parameters
    ----------
    block : int
        64-bit plaintext.
    key : int
        64-bit key.
    rounds : int, optional
        Number of rounds, 1 to 16; fewer than 16 is not DES, only for attacks.

    Returns
    -------
    int

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> hex(symmetric.des_encrypt(0x0123456789ABCDEF, 0x133457799BBCDFF1))
    '0x85e813540f0ab405'
    """
    return _crypt(block, key, rounds, decrypt=False)


def des_decrypt(block: int, key: int, rounds: int = 16) -> int:
    """Decrypt one 64-bit block: the same network with the subkeys reversed.

    Parameters
    ----------
    block : int
        64-bit ciphertext.
    key : int
        64-bit key.
    rounds : int, optional
        Number of rounds used to encrypt.

    Returns
    -------
    int

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> hex(symmetric.des_decrypt(0x85E813540F0AB405, 0x133457799BBCDFF1))
    '0x123456789abcdef'
    """
    return _crypt(block, key, rounds, decrypt=True)


def des_cipher(key: int, rounds: int = 16) -> BlockCipher:
    """DES under one key as a block cipher on 8-byte blocks.

    The result is a :class:`~cybersecuritykit.symmetric.core.base.BlockCipher`.

    Parameters
    ----------
    key : int
        64-bit key.
    rounds : int, optional
        Number of rounds.

    Returns
    -------
    BlockCipher

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> symmetric.des_cipher(0x133457799BBCDFF1).encrypt(bytes.fromhex("0123456789abcdef")).hex()
    '85e813540f0ab405'
    """
    check_word(key, 64, "key")
    _check_rounds(rounds)
    name = "DES" if rounds == 16 else f"DES ({rounds} rounds)"
    return block_cipher(
        name, 8, lambda x: des_encrypt(x, key, rounds), lambda x: des_decrypt(x, key, rounds)
    )
