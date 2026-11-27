"""The Advanced Encryption Standard, Rijndael (2001).

National Institute of Standards and Technology, *Advanced Encryption
Standard (AES)*, FIPS PUB 197 (November 26, 2001),
https://doi.org/10.6028/NIST.FIPS.197, standardizing J. Daemen and
V. Rijmen's Rijndael. AES is a substitution-permutation network on a
:math:`4 \\times 4` matrix of bytes. Each round applies

.. math::

    \\mathrm{AddRoundKey} \\circ \\mathrm{MixColumns} \\circ
    \\mathrm{ShiftRows} \\circ \\mathrm{SubBytes},

where SubBytes is inversion in :math:`\\mathrm{GF}(2^8)` followed by an affine
map, and MixColumns multiplies each column by a fixed MDS matrix. The last
round omits MixColumns. 10, 12 or 14 rounds for 128-, 192- and 256-bit keys.

This is the full cipher, checked against FIPS 197, with an optional reduced
number of rounds (the last one still without MixColumns) for the Square
attack. Pure Python and not constant time: its table lookups are exactly
what cache-timing attacks exploit.
"""

from cybersecuritykit import _validation
from cybersecuritykit.symmetric.core.base import BlockCipher

__all__ = [
    "AES_INV_SBOX",
    "AES_SBOX",
    "aes_cipher",
    "aes_decrypt",
    "aes_encrypt",
    "aes_key_expansion",
    "aes_master_key",
]


def _xtime(a: int) -> int:
    a <<= 1
    return a ^ 0x11B if a & 0x100 else a


def _gmul(a: int, b: int) -> int:
    out = 0
    while b:
        if b & 1:
            out ^= a
        a, b = _xtime(a), b >> 1
    return out


def _sbox() -> tuple[int, ...]:
    table = []
    for x in range(256):
        inv = next((y for y in range(1, 256) if _gmul(x, y) == 1), 0)
        s = inv
        for shift in range(1, 5):
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        table.append(s ^ 0x63)
    return tuple(table)


AES_SBOX: tuple[int, ...] = _sbox()
"""The SubBytes table.

Inversion in :math:`\\mathrm{GF}(2^8)` followed by the FIPS 197 affine map.
"""

AES_INV_SBOX: tuple[int, ...] = tuple(AES_SBOX.index(y) for y in range(256))
"""The inverse of :data:`AES_SBOX`."""

_ROUNDS = {16: 10, 24: 12, 32: 14}


def _check_key(key: bytes) -> int:
    _validation.byte_string(key, "key")
    if len(key) not in _ROUNDS:
        raise ValueError("key must be 16, 24 or 32 bytes")
    return _ROUNDS[len(key)]


def aes_key_expansion(key: bytes) -> tuple[bytes, ...]:
    """Expand a key into the :math:`N_r + 1` round keys of 16 bytes.

    Parameters
    ----------
    key : bytes
        16, 24 or 32 bytes.

    Returns
    -------
    tuple of bytes

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> keys = symmetric.aes_key_expansion(bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"))
    >>> len(keys), keys[10].hex()
    (11, 'd014f9a8c9ee2589e13f0cc8b6630ca6')
    """
    nr = _check_key(key)
    nk = len(key) // 4
    words = [list(key[4 * i : 4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = list(words[i - 1])
        if i % nk == 0:
            t = [AES_SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        elif nk > 6 and i % nk == 4:
            t = [AES_SBOX[b] for b in t]
        words.append([a ^ b for a, b in zip(words[i - nk], t, strict=True)])
    flat = [b for w in words for b in w]
    return tuple(bytes(flat[16 * r : 16 * r + 16]) for r in range(nr + 1))


def aes_master_key(round_key: bytes, round_index: int) -> bytes:
    """Run the AES-128 key schedule backwards from round key ``round_index`` to the key.

    The schedule is invertible, so one recovered round key is the whole key;
    the Square attack relies on this.

    Parameters
    ----------
    round_key : bytes
        A 16-byte AES-128 round key.
    round_index : int
        Its index, 0 to 10 (0 is the key itself).

    Returns
    -------
    bytes

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> key = bytes(range(16))
    >>> symmetric.aes_master_key(symmetric.aes_key_expansion(key)[4], 4) == key
    True
    """
    _validation.byte_string(round_key, "round_key")
    if len(round_key) != 16:
        raise ValueError("round_key must be 16 bytes")
    _validation.integer(round_index, "round_index")
    if round_index > 10:
        raise ValueError("round_index must be between 0 and 10")
    rcons = [1]
    for _ in range(9):
        rcons.append(_xtime(rcons[-1]))
    w = [list(round_key[4 * i : 4 * i + 4]) for i in range(4)]
    for r in range(round_index, 0, -1):
        prev = [[0] * 4 for _ in range(4)]
        for i in (3, 2, 1):
            prev[i] = [a ^ b for a, b in zip(w[i], w[i - 1], strict=True)]
        t = [AES_SBOX[b] for b in prev[3][1:] + prev[3][:1]]
        t[0] ^= rcons[r - 1]
        prev[0] = [a ^ b for a, b in zip(w[0], t, strict=True)]
        w = prev
    return bytes(b for word in w for b in word)


def _check_block(block: bytes) -> list[int]:
    _validation.byte_string(block, "block")
    if len(block) != 16:
        raise ValueError("block must be 16 bytes")
    return list(block)


def _check_rounds(rounds: int | None, nr: int) -> int:
    if rounds is None:
        return nr
    _validation.integer(rounds, "rounds", minimum=1)
    if rounds > nr:
        raise ValueError(f"rounds must be between 1 and {nr}")
    return rounds


def _shift_rows(s: list[int], direction: int) -> list[int]:
    return [s[r + 4 * ((c + direction * r) % 4)] for c in range(4) for r in range(4)]


def _mix_columns(s: list[int], matrix: tuple[int, int, int, int]) -> list[int]:
    out = []
    for c in range(4):
        col = s[4 * c : 4 * c + 4]
        for r in range(4):
            v = 0
            for j in range(4):
                v ^= _gmul(matrix[(j - r) % 4], col[j])
            out.append(v)
    return out


_MIX = (2, 3, 1, 1)
_INV_MIX = (14, 11, 13, 9)


def aes_encrypt(block: bytes, key: bytes, rounds: int | None = None) -> bytes:
    """Encrypt one 16-byte block.

    Parameters
    ----------
    block : bytes
        16-byte plaintext.
    key : bytes
        16, 24 or 32 bytes.
    rounds : int, optional
        Number of rounds, default the standard 10, 12 or 14. The last round
        omits MixColumns whatever the count.

    Returns
    -------
    bytes

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> plain = bytes.fromhex("00112233445566778899aabbccddeeff")
    >>> symmetric.aes_encrypt(plain, bytes(range(16))).hex()
    '69c4e0d86a7b0430d8cdb78070b4c55a'
    """
    s = _check_block(block)
    nr = _check_rounds(rounds, _check_key(key))
    keys = aes_key_expansion(key)
    s = [a ^ b for a, b in zip(s, keys[0], strict=True)]
    for r in range(1, nr + 1):
        s = _shift_rows([AES_SBOX[b] for b in s], 1)
        if r < nr:
            s = _mix_columns(s, _MIX)
        s = [a ^ b for a, b in zip(s, keys[r], strict=True)]
    return bytes(s)


def aes_decrypt(block: bytes, key: bytes, rounds: int | None = None) -> bytes:
    """Invert :func:`aes_encrypt`.

    Parameters
    ----------
    block : bytes
        16-byte ciphertext.
    key : bytes
        16, 24 or 32 bytes.
    rounds : int, optional
        Number of rounds used to encrypt.

    Returns
    -------
    bytes

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> cipher = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    >>> symmetric.aes_decrypt(cipher, bytes(range(16))).hex()
    '00112233445566778899aabbccddeeff'
    """
    s = _check_block(block)
    nr = _check_rounds(rounds, _check_key(key))
    keys = aes_key_expansion(key)
    for r in range(nr, 0, -1):
        s = [a ^ b for a, b in zip(s, keys[r], strict=True)]
        if r < nr:
            s = _mix_columns(s, _INV_MIX)
        s = [AES_INV_SBOX[b] for b in _shift_rows(s, -1)]
    return bytes(a ^ b for a, b in zip(s, keys[0], strict=True))


def aes_cipher(key: bytes, rounds: int | None = None) -> BlockCipher:
    """AES under one key as a block cipher on 16-byte blocks.

    The result is a :class:`~cybersecuritykit.symmetric.core.base.BlockCipher`.

    Parameters
    ----------
    key : bytes
        16, 24 or 32 bytes.
    rounds : int, optional
        Number of rounds, default the standard count.

    Returns
    -------
    BlockCipher

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> symmetric.aes_cipher(bytes(16)).name
    'AES-128'
    """
    nr = _check_rounds(rounds, _check_key(key))
    name = f"AES-{8 * len(key)}"
    if nr != _ROUNDS[len(key)]:
        name += f" ({nr} rounds)"
    return BlockCipher(
        name, 16, lambda b: aes_encrypt(b, key, nr), lambda b: aes_decrypt(b, key, nr)
    )
