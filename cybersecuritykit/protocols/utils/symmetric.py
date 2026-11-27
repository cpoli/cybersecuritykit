"""Symmetric building blocks for the protocol models, built on :mod:`hmac` and :mod:`hashlib`.

The protocols on this page need an authenticated cipher, a key-derivation
function and an unambiguous way to concatenate fields. These stand-ins are
deliberately simple: the keystream is HMAC-SHA256 in counter mode and the
tag is HMAC-SHA256 over the nonce and ciphertext (encrypt-then-MAC), which
is sound in structure but not a vetted AEAD such as AES-GCM.
"""

import hashlib
import hmac

from cybersecuritykit import _validation

__all__: list[str] = ["hkdf", "keystream", "open_box", "pack", "seal_box", "unpack"]

_TAG = 16


def hkdf(ikm: bytes, *, salt: bytes = b"", info: bytes = b"", length: int = 32) -> bytes:
    """HKDF-SHA256 extract-then-expand (Krawczyk; RFC 5869).

    Examples
    --------
    >>> from cybersecuritykit.protocols.utils import hkdf
    >>> hkdf(bytes(22), length=8).hex()
    'a51460fa6691f532'
    """
    _validation.byte_string(ikm, "ikm")
    _validation.byte_string(salt, "salt")
    _validation.byte_string(info, "info")
    _validation.integer(length, "length", minimum=1)
    if length > 255 * 32:
        raise ValueError("HKDF-SHA256 output is at most 8160 bytes")
    prk = hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out, counter = out + block, counter + 1
    return out[:length]


def keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """``length`` bytes of HMAC-SHA256 counter-mode keystream for ``(key, nonce)``.

    Reusing a ``(key, nonce)`` pair reuses the keystream, which is exactly
    what a key-reinstallation attack exploits.

    Examples
    --------
    >>> from cybersecuritykit.protocols.utils import keystream
    >>> len(keystream(b"key", b"nonce", 40))
    40
    """
    _validation.byte_string(key, "key")
    _validation.byte_string(nonce, "nonce")
    _validation.integer(length, "length")
    blocks = (length + 31) // 32
    stream = b"".join(
        hmac.new(key, nonce + i.to_bytes(4, "big"), hashlib.sha256).digest() for i in range(blocks)
    )
    return stream[:length]


def _tag(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    data = pack(nonce, ciphertext)
    return hmac.new(key, b"tag" + data, hashlib.sha256).digest()[:_TAG]


def seal_box(key: bytes, plaintext: bytes, nonce: bytes) -> bytes:
    """Encrypt and authenticate ``plaintext``; the box carries its nonce.

    Examples
    --------
    >>> from cybersecuritykit.protocols.utils import open_box, seal_box
    >>> open_box(b"k", seal_box(b"k", b"hello", b"n"))
    b'hello'
    """
    _validation.byte_string(plaintext, "plaintext")
    stream = keystream(key, nonce, len(plaintext))
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream, strict=True))
    return pack(nonce, ciphertext, _tag(key, nonce, ciphertext))


def open_box(key: bytes, box: bytes) -> bytes:
    """Check and decrypt a box made by :func:`seal_box`.

    Raises
    ------
    ValueError
        The box is malformed, or its tag does not verify under ``key``.
    """
    _validation.byte_string(key, "key")
    try:
        nonce, ciphertext, tag = unpack(box)
    except ValueError:
        raise ValueError("box is too short or malformed") from None
    if not hmac.compare_digest(tag, _tag(key, nonce, ciphertext)):
        raise ValueError("authentication failed")
    stream = keystream(key, nonce, len(ciphertext))
    return bytes(a ^ b for a, b in zip(ciphertext, stream, strict=True))


def pack(*fields: bytes) -> bytes:
    """Concatenate fields with 4-byte length prefixes, so the split is unambiguous.

    Examples
    --------
    >>> from cybersecuritykit.protocols.utils import pack, unpack
    >>> unpack(pack(b"A", b"", b"Na"))
    (b'A', b'', b'Na')
    """
    for field in fields:
        _validation.byte_string(field, "field")
    return b"".join(len(f).to_bytes(4, "big") + f for f in fields)


def unpack(data: bytes) -> tuple[bytes, ...]:
    """Split data made by :func:`pack` back into its fields.

    Raises
    ------
    ValueError
        A length prefix runs past the end of the data.
    """
    _validation.byte_string(data, "data")
    fields, i = [], 0
    while i < len(data):
        if i + 4 > len(data):
            raise ValueError("truncated length prefix")
        size = int.from_bytes(data[i : i + 4], "big")
        if i + 4 + size > len(data):
            raise ValueError("field runs past the end of the data")
        fields.append(data[i + 4 : i + 4 + size])
        i += 4 + size
    return tuple(fields)
