"""Galois/Counter Mode (2004) and Joux's forbidden attack (2006).

D. A. McGrew and J. Viega, "The security and performance of the
Galois/Counter Mode (GCM) of operation", *INDOCRYPT 2004*, LNCS 3348,
343-355, https://doi.org/10.1007/978-3-540-30556-9_27, standardized in
NIST SP 800-38D (2007), https://doi.org/10.6028/NIST.SP.800-38D. GCM
encrypts in counter mode and authenticates with a polynomial in the hash
key :math:`H = E_K(0^{128})` over :math:`\\mathrm{GF}(2^{128})`:

.. math::

    T = E_K(J_0) \\oplus \\sum_{i=1}^{m} X_i H^{m - i + 1},

where :math:`X_1, \\dots, X_m` are the padded AAD blocks, the ciphertext
blocks and a final length block. A. Joux's comment to NIST, "Authentication
failures in NIST version of GCM" (2006), shows why the nonce must never
repeat: two messages under one nonce share the mask :math:`E_K(J_0)`, so
their tags' sum is a known polynomial in :math:`H`. For one-block
ciphertexts with equal AAD it is
:math:`T_1 \\oplus T_2 = (C_1 \\oplus C_2) H^2`, which gives :math:`H`, then
the mask, then a valid tag for any ciphertext. Here the cipher is AES-128
and the nonce is 96 bits.
"""

import hmac

from cybersecuritykit import _validation
from cybersecuritykit.symmetric.core.base import GCMCiphertext, GCMForgery
from cybersecuritykit.symmetric.systems.aes import aes_encrypt

__all__ = ["gcm_decrypt", "gcm_encrypt", "gcm_forbidden_attack", "gf128_multiply", "ghash"]

_R = 0xE1 << 120
_MASK = (1 << 128) - 1


def gf128_multiply(x: int, y: int) -> int:
    """Multiply in GCM's :math:`\\mathrm{GF}(2^{128})`, bits reflected as in SP 800-38D.

    Parameters
    ----------
    x, y : int
        128-bit field elements; the most significant bit is the coefficient
        of :math:`1`, so the field's one is ``1 << 127``.

    Returns
    -------
    int

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> symmetric.gf128_multiply(0x1234, 1 << 127) == 0x1234
    True
    """
    _validation.integer(x, "x")
    _validation.integer(y, "y")
    if x > _MASK or y > _MASK:
        raise ValueError("field elements must fit in 128 bits")
    z, v = 0, y
    for i in range(127, -1, -1):
        if x >> i & 1:
            z ^= v
        v = (v >> 1) ^ _R if v & 1 else v >> 1
    return z


def _power(x: int, e: int) -> int:
    result = 1 << 127
    while e:
        if e & 1:
            result = gf128_multiply(result, x)
        x = gf128_multiply(x, x)
        e >>= 1
    return result


def _blocks(data: bytes) -> list[int]:
    padded = data + bytes(-len(data) % 16)
    return [int.from_bytes(padded[i : i + 16], "big") for i in range(0, len(padded), 16)]


def ghash(hash_key: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    """GHASH of the AAD, the ciphertext and their bit lengths under ``hash_key``.

    Parameters
    ----------
    hash_key : bytes
        :math:`H`, 16 bytes.
    aad, ciphertext : bytes
        Each zero-padded to whole blocks.

    Returns
    -------
    bytes
        16 bytes.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> symmetric.ghash(bytes(16), b"", b"any")
    b'\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00'
    """
    _validation.byte_string(hash_key, "hash_key")
    if len(hash_key) != 16:
        raise ValueError("hash key must be 16 bytes")
    _validation.byte_string(aad, "aad")
    _validation.byte_string(ciphertext, "ciphertext")
    h = int.from_bytes(hash_key, "big")
    length = (8 * len(aad)) << 64 | 8 * len(ciphertext)
    y = 0
    for block in [*_blocks(aad), *_blocks(ciphertext), length]:
        y = gf128_multiply(y ^ block, h)
    return y.to_bytes(16, "big")


def _setup(key: bytes, nonce: bytes) -> tuple[bytes, int]:
    _validation.byte_string(key, "key")
    if len(key) != 16:
        raise ValueError("key must be 16 bytes (AES-128)")
    _validation.byte_string(nonce, "nonce")
    if len(nonce) != 12:
        raise ValueError("nonce must be 12 bytes")
    return aes_encrypt(bytes(16), key), int.from_bytes(nonce, "big") << 32 | 1


def _ctr(key: bytes, j0: int, data: bytes) -> bytes:
    out = bytearray()
    for n, start in enumerate(range(0, len(data), 16), start=1):
        counter = (j0 & ~0xFFFFFFFF) | ((j0 + n) & 0xFFFFFFFF)
        stream = aes_encrypt(counter.to_bytes(16, "big"), key)
        out += bytes(a ^ b for a, b in zip(data[start : start + 16], stream, strict=False))
    return bytes(out)


def _tag(key: bytes, h: bytes, j0: int, aad: bytes, ciphertext: bytes) -> bytes:
    s = ghash(h, aad, ciphertext)
    mask = aes_encrypt(j0.to_bytes(16, "big"), key)
    return bytes(a ^ b for a, b in zip(s, mask, strict=True))


def gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> GCMCiphertext:
    """Encrypt and authenticate with AES-128-GCM.

    Parameters
    ----------
    key : bytes
        16-byte AES key.
    nonce : bytes
        12-byte nonce; must never repeat under one key.
    plaintext : bytes
    aad : bytes, optional
        Additional authenticated data, not encrypted.

    Returns
    -------
    GCMCiphertext

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> symmetric.gcm_encrypt(bytes(16), bytes(12), b"").tag.hex()
    '58e2fccefa7e3061367f1d57a4e7455a'
    """
    h, j0 = _setup(key, nonce)
    _validation.byte_string(plaintext, "plaintext")
    ciphertext = _ctr(key, j0, plaintext)
    return GCMCiphertext(ciphertext, _tag(key, h, j0, aad, ciphertext))


def gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    """Verify the tag, then decrypt; raise ``ValueError`` on any mismatch.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> sealed = symmetric.gcm_encrypt(bytes(16), bytes(12), b"hi")
    >>> symmetric.gcm_decrypt(bytes(16), bytes(12), sealed.ciphertext, sealed.tag)
    b'hi'
    """
    h, j0 = _setup(key, nonce)
    _validation.byte_string(ciphertext, "ciphertext")
    _validation.byte_string(tag, "tag")
    if len(tag) != 16:
        raise ValueError("tag must be 16 bytes")
    if not hmac.compare_digest(_tag(key, h, j0, aad, ciphertext), tag):
        raise ValueError("authentication failed")
    return _ctr(key, j0, ciphertext)


def gcm_forbidden_attack(
    ciphertext1: bytes,
    tag1: bytes,
    ciphertext2: bytes,
    tag2: bytes,
    forged_ciphertext: bytes,
    aad: bytes = b"",
) -> GCMForgery:
    """Forge a GCM tag from two one-block messages that reused a nonce.

    Parameters
    ----------
    ciphertext1, ciphertext2 : bytes
        Two different 16-byte ciphertexts under the same key and nonce.
    tag1, tag2 : bytes
        Their tags.
    forged_ciphertext : bytes
        Any 16-byte ciphertext to authenticate.
    aad : bytes, optional
        The AAD shared by all three messages.

    Returns
    -------
    GCMForgery
        The recovered hash key and a tag that verifies for ``forged_ciphertext``
        under the reused nonce.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> key, nonce = bytes(range(16)), bytes(12)
    >>> a = symmetric.gcm_encrypt(key, nonce, b"A" * 16)
    >>> b = symmetric.gcm_encrypt(key, nonce, b"B" * 16)
    >>> f = symmetric.gcm_forbidden_attack(a.ciphertext, a.tag, b.ciphertext, b.tag, bytes(16))
    >>> keystream = bytes(x ^ ord("A") for x in a.ciphertext)
    >>> symmetric.gcm_decrypt(key, nonce, f.ciphertext, f.tag) == keystream
    True
    """
    values = []
    for name, value in (
        ("ciphertext1", ciphertext1),
        ("tag1", tag1),
        ("ciphertext2", ciphertext2),
        ("tag2", tag2),
        ("forged_ciphertext", forged_ciphertext),
    ):
        _validation.byte_string(value, name)
        if len(value) != 16:
            raise ValueError(f"{name} must be 16 bytes (one block)")
        values.append(int.from_bytes(value, "big"))
    c1, t1, c2, t2, _ = values
    if c1 == c2:
        raise ValueError("the two ciphertexts must differ")
    h_squared = gf128_multiply(t1 ^ t2, _power(c1 ^ c2, (1 << 128) - 2))
    h = _power(h_squared, 1 << 127).to_bytes(16, "big")
    mask = t1 ^ int.from_bytes(ghash(h, aad, ciphertext1), "big")
    tag = mask ^ int.from_bytes(ghash(h, aad, forged_ciphertext), "big")
    return GCMForgery(h, forged_ciphertext, tag.to_bytes(16, "big"))
