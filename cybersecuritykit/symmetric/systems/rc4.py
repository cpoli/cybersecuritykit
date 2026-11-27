"""RC4 and the Fluhrer-Mantin-Shamir attack on WEP (2001).

S. Fluhrer, I. Mantin and A. Shamir, "Weaknesses in the key scheduling
algorithm of RC4", *Selected Areas in Cryptography 2001*, LNCS 2259, 1-24,
https://doi.org/10.1007/3-540-45537-X_1. RC4's key schedule runs

.. math::

    j \\leftarrow j + S[i] + K[i \\bmod \\ell], \\qquad S[i] \\leftrightarrow S[j],

for :math:`i = 0, \\dots, 255`, and its first output byte is
:math:`S[S[1] + S[S[1]]]`. WEP keys each packet with
:math:`K = \\mathit{IV} \\,\\|\\, \\mathit{secret}` and sends the 3-byte IV in
the clear. For an IV :math:`(A + 3, 255, X)` the attacker can run the first
:math:`A + 3` steps; when :math:`S[1] < A + 3` and
:math:`S[1] + S[S[1]] = A + 3`, the first output reveals, with probability
about :math:`e^{-3} \\approx 5\\%`,

.. math::

    K[A + 3] = S^{-1}[o_1] - j_{A+2} - S_{A+2}[A + 3],

against :math:`1/256` for any other value. The first plaintext byte of an
802.11 frame is the SNAP header ``0xAA``, so :math:`o_1` is known; voting
recovers the secret one byte at a time. The packets here are synthetic
byte strings, not radio frames.
"""

import zlib
from collections import Counter
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.symmetric.core.base import FMSResult, WEPPacket

__all__ = ["fms_attack", "fms_weak_ivs", "rc4_encrypt", "rc4_keystream", "wep_encrypt"]


def _check_key(key: bytes) -> bytes:
    _validation.byte_string(key, "key", allow_empty=False)
    if len(key) > 256:
        raise ValueError("key must be 1 to 256 bytes")
    return key


def rc4_keystream(key: bytes, length: int) -> bytes:
    """The first ``length`` bytes of RC4's keystream under ``key``.

    Parameters
    ----------
    key : bytes
        1 to 256 bytes.
    length : int
        Non-negative.

    Returns
    -------
    bytes

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> symmetric.rc4_keystream(bytes.fromhex("0102030405"), 4).hex()
    'b2396305'
    """
    _check_key(key)
    _validation.integer(length, "length")
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) % 256
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for _ in range(length):
        i = (i + 1) % 256
        j = (j + s[i]) % 256
        s[i], s[j] = s[j], s[i]
        out.append(s[(s[i] + s[j]) % 256])
    return bytes(out)


def rc4_encrypt(key: bytes, data: bytes) -> bytes:
    """XOR ``data`` with RC4's keystream (encryption and decryption are the same).

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> symmetric.rc4_encrypt(b"Key", b"Plaintext").hex()
    'bbf316e8d940af0ad3'
    """
    _validation.byte_string(data, "data")
    stream = rc4_keystream(key, len(data))
    return bytes(a ^ b for a, b in zip(data, stream, strict=True))


def wep_encrypt(iv: bytes, key: bytes, payload: bytes) -> WEPPacket:
    """Encrypt a payload WEP-style: RC4 under ``iv || key`` over ``payload || CRC-32``.

    Parameters
    ----------
    iv : bytes
        The 3-byte per-packet IV, sent in the clear.
    key : bytes
        The shared secret (5 bytes for WEP-40).
    payload : bytes
        The plaintext; its CRC-32 is appended little-endian as the ICV.

    Returns
    -------
    WEPPacket

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> len(symmetric.wep_encrypt(b"abc", b"12345", b"hi").ciphertext)
    6
    """
    _validation.byte_string(iv, "iv")
    if len(iv) != 3:
        raise ValueError("iv must be 3 bytes")
    _validation.byte_string(payload, "payload")
    icv = zlib.crc32(payload).to_bytes(4, "little")
    return WEPPacket(iv, rc4_encrypt(iv + _check_key(key), payload + icv))


def fms_weak_ivs(key_length: int) -> tuple[bytes, ...]:
    """The FMS weak IVs :math:`(A + 3, 255, X)` for every secret byte :math:`A`.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> len(symmetric.fms_weak_ivs(5))
    1280
    """
    _validation.integer(key_length, "key_length", minimum=1)
    return tuple(bytes([a + 3, 255, x]) for a in range(key_length) for x in range(256))


def fms_attack(
    packets: Sequence[WEPPacket], key_length: int, first_plaintext_byte: int = 0xAA
) -> FMSResult:
    """Recover a WEP secret from packets by FMS voting, one byte at a time.

    Parameters
    ----------
    packets : sequence of WEPPacket
        Captured (here: simulated) packets.
    key_length : int
        Secret length in bytes.
    first_plaintext_byte : int, optional
        The known first plaintext byte (the SNAP header ``0xAA``).

    Returns
    -------
    FMSResult
        ``votes`` holds the winning vote count of each byte.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> secret = b"\\x0b\\xad"
    >>> packets = [symmetric.wep_encrypt(iv, secret, b"\\xaa")
    ...            for iv in symmetric.fms_weak_ivs(2)]
    >>> symmetric.fms_attack(packets, 2).key == secret
    True
    """
    captured = tuple(packets)
    if not captured:
        raise ValueError("need at least one packet")
    _validation.integer(key_length, "key_length", minimum=1)
    _validation.integer(first_plaintext_byte, "first_plaintext_byte")
    if first_plaintext_byte > 255:
        raise ValueError("first_plaintext_byte must be a byte")
    key = bytearray()
    votes = []
    for a in range(key_length):
        target = a + 3
        tally: Counter[int] = Counter()
        for packet in captured:
            known = packet.iv + bytes(key)
            s = list(range(256))
            j = 0
            for i in range(target):
                j = (j + s[i] + known[i]) % 256
                s[i], s[j] = s[j], s[i]
            if s[1] < target and (s[1] + s[s[1]]) % 256 == target:
                out = packet.ciphertext[0] ^ first_plaintext_byte
                tally[(s.index(out) - j - s[target]) % 256] += 1
        byte, count = max(tally.items(), key=lambda kv: (kv[1], -kv[0]), default=(0, 0))
        key.append(byte)
        votes.append(count)
    return FMSResult(bytes(key), tuple(votes), len(captured))
