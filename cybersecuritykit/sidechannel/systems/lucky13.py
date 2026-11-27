r"""Lucky Thirteen: a timing padding oracle in TLS CBC records (AlFardan and Paterson, 2013).

A TLS 1.0-1.2 CBC record is :math:`\mathrm{CBC}_K(\text{payload} \| \mathrm{MAC} \| \text{pad})`.
The receiver decrypts, strips the padding, and checks the HMAC-SHA1 over the
13-byte header and the payload. RFC 5246 told implementations to treat bad
padding as zero-length padding so that the MAC check still runs, but how long
that check takes depends on how many SHA-1 compression blocks the MAC input
spans:

.. math::

   \text{compressions}(\ell) = \left\lfloor \frac{64 + 13 + \ell + 9 + 63}{64} \right\rfloor,

where :math:`\ell` is the payload length after stripping. On a 64-byte
record, an invalid pad or a ``00`` pad leaves :math:`\ell = 43` and costs
three compressions; a valid pad of length one or more leaves at most 42 bytes
and costs two. The attacker places a target ciphertext block last, behind a
block :math:`\Delta` she controls, and the time tells her whether
:math:`D_K(C_t) \oplus \Delta` ends in valid padding: a padding oracle, and
with it the plaintext :math:`P_t = D_K(C_t) \oplus C_{t-1}`.

Here the receiver's time is the compression count plus Gaussian noise, so
no clock is read. Sequence number zero and application-data records are
assumed.
"""

import functools
import hashlib
import hmac
import random
import statistics
from collections.abc import Callable
from itertools import pairwise

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.sidechannel.core.base import Lucky13Result
from cybersecuritykit.sidechannel.utils.noise import check_noise, jitter
from cybersecuritykit.symmetric.systems.aes import aes_cipher
from cybersecuritykit.symmetric.systems.modes import cbc_encrypt

__all__: list[str] = ["lucky13_attack", "lucky13_receiver", "tls_cbc_seal"]

_BLOCK = 16
_MAC_SIZE = 20
_SHORTLIST = 64


def _header(length: int) -> bytes:
    return bytes(8) + bytes([0x17, 0x03, 0x03]) + length.to_bytes(2, "big")


def _check_key(key: bytes, name: str) -> None:
    _validation.byte_string(key, name)
    if len(key) != 16:
        raise ValueError(f"{name} must be 16 bytes")


def _check_block(block: bytes, name: str) -> None:
    _validation.byte_string(block, name)
    if len(block) != _BLOCK:
        raise ValueError(f"{name} must be one 16-byte block")


def tls_cbc_seal(
    enc_key: bytes, mac_key: bytes, payload: bytes, *, seed: int = DEFAULT_SEED
) -> bytes:
    """Protect a payload as a TLS 1.2 AES-128-CBC / HMAC-SHA1 record.

    Parameters
    ----------
    enc_key : bytes
        The 16-byte AES key.
    mac_key : bytes
        The 16-byte HMAC key.
    payload : bytes
        Application data.
    seed : int
        Seed of the explicit IV.

    Returns
    -------
    bytes
        The explicit IV followed by the CBC ciphertext of
        payload, MAC and padding.

    Examples
    --------
    >>> from cybersecuritykit import sidechannel
    >>> record = sidechannel.tls_cbc_seal(bytes(16), bytes(16), b"GET / HTTP/1.1\\r\\n")
    >>> len(record)
    64
    """
    _check_key(enc_key, "enc_key")
    _check_key(mac_key, "mac_key")
    _validation.byte_string(payload, "payload")
    _validation.seed(seed)
    tag = hmac.new(mac_key, _header(len(payload)) + payload, hashlib.sha1).digest()
    pad = 15 - (len(payload) + _MAC_SIZE) % _BLOCK
    iv = random.Random(seed).randbytes(_BLOCK)
    plaintext = payload + tag + bytes([pad]) * (pad + 1)
    return iv + cbc_encrypt(aes_cipher(enc_key), iv, plaintext)


def lucky13_receiver(
    enc_key: bytes, mac_key: bytes, *, noise: float = 0.25, seed: int = DEFAULT_SEED
) -> Callable[[bytes], float]:
    """A simulated TLS receiver whose rejection time leaks the padding length.

    Parameters
    ----------
    enc_key : bytes
        The 16-byte AES key.
    mac_key : bytes
        The 16-byte HMAC key.
    noise : float, default 0.25
        Standard deviation of the timing noise, in compression times.
    seed : int
        Seed of the noise.

    Returns
    -------
    collections.abc.Callable
        Maps a record (explicit IV and at least two ciphertext blocks) to the
        time of its MAC check, in SHA-1 compression units. Every forged record
        is rejected, as in TLS; only the time differs.

    Examples
    --------
    >>> from cybersecuritykit import sidechannel
    >>> receive = sidechannel.lucky13_receiver(bytes(16), bytes(16), noise=0)
    >>> receive(sidechannel.tls_cbc_seal(bytes(16), bytes(16), b"GET / HTTP/1.1\\r\\n"))
    2.0
    """
    _check_key(enc_key, "enc_key")
    _check_key(mac_key, "mac_key")
    check_noise(noise)
    _validation.seed(seed)
    decrypt = functools.lru_cache(maxsize=4096)(aes_cipher(enc_key).decrypt)
    rng = random.Random(seed)

    def receive(record: bytes) -> float:
        _validation.byte_string(record, "record")
        if len(record) % _BLOCK or len(record) < 3 * _BLOCK:
            raise ValueError("record must be an IV and at least two whole blocks")
        blocks = [record[i : i + _BLOCK] for i in range(0, len(record), _BLOCK)]
        plaintext = b"".join(
            bytes(a ^ b for a, b in zip(decrypt(c), prev, strict=True))
            for prev, c in pairwise(blocks)
        )
        pad = plaintext[-1]
        valid = pad + 1 + _MAC_SIZE <= len(plaintext) and all(
            v == pad for v in plaintext[-pad - 1 :]
        )
        strip = pad + 1 if valid else 1
        length = len(plaintext) - strip - _MAC_SIZE
        payload, tag = plaintext[:length], plaintext[length : length + _MAC_SIZE]
        expected = hmac.new(mac_key, _header(length) + payload, hashlib.sha1).digest()
        hmac.compare_digest(tag, expected)
        compressions = (64 + 13 + length + 9 + 63) // 64
        return compressions + jitter(rng, noise)

    return receive


def lucky13_attack(
    receiver: Callable[[bytes], float],
    previous: bytes,
    target: bytes,
    *,
    count: int = 2,
    known: bytes = b"",
    repeats: int = 16,
    seed: int = DEFAULT_SEED,
) -> Lucky13Result:
    """Recover the trailing plaintext bytes of a ciphertext block from rejection times.

    Parameters
    ----------
    receiver : collections.abc.Callable
        A timing receiver such as :func:`lucky13_receiver`.
    previous : bytes
        The ciphertext block before the target (the IV for the first block).
    target : bytes
        The ciphertext block to decrypt.
    count : int, default 2
        Trailing plaintext bytes to recover, 1 to 16.
    known : bytes, optional
        Trailing plaintext bytes already known (none by default), such as an
        HTTP line ending.
        Without them the first two bytes cost a :math:`2^{16}` search, as in
        the paper; each further byte costs 256 guesses.
    repeats : int, default 16
        Timings averaged per guess to beat the noise.
    seed : int
        Seed of the filler blocks.

    Returns
    -------
    ~cybersecuritykit.sidechannel.core.base.Lucky13Result

    Examples
    --------
    >>> from cybersecuritykit import sidechannel
    >>> record = sidechannel.tls_cbc_seal(bytes(16), bytes(16), b"GET / HTTP/1.1\\r\\n")
    >>> receive = sidechannel.lucky13_receiver(bytes(16), bytes(16))
    >>> result = sidechannel.lucky13_attack(
    ...     receive, record[:16], record[16:32], count=3, known=b"\\r\\n", repeats=4
    ... )
    >>> result.plaintext
    b'1\\r\\n'
    """
    _check_block(previous, "previous")
    _check_block(target, "target")
    _validation.integer(count, "count", minimum=1)
    if count > _BLOCK:
        raise ValueError("count must be at most 16")
    _validation.byte_string(known, "known")
    if len(known) > count:
        raise ValueError("known must not be longer than count")
    _validation.integer(repeats, "repeats", minimum=1)
    _validation.seed(seed)
    filler = random.Random(seed).randbytes(3 * _BLOCK)
    queries = 0

    def time(delta: bytes, samples: int) -> float:
        nonlocal queries
        queries += samples
        record = filler + delta + target
        return statistics.fmean(receiver(record) for _ in range(samples))

    # intermediate[i] = D_K(target)[i] for the trailing positions found so far
    intermediate = {
        _BLOCK - len(known) + i: v ^ previous[_BLOCK - len(known) + i] for i, v in enumerate(known)
    }
    if not known:
        singles = []
        for guess in range(1 << 16):
            delta = bytes(14) + guess.to_bytes(2, "big")
            singles.append((time(delta, 1), guess))
        shortlist = sorted(singles)[:_SHORTLIST]
        means = sorted((time(bytes(14) + g.to_bytes(2, "big"), repeats), g) for _, g in shortlist)
        cut = (means[0][0] + statistics.median(m for m, _ in means)) / 2
        # Ending 02 02 needs byte 13 to be 02 as well; disturbing it rules that out.
        guess = next(
            (
                g
                for m, g in means
                if m < cut and time(b"\x00" * 13 + b"\x01" + g.to_bytes(2, "big"), repeats) < cut
            ),
            means[0][1],
        )
        intermediate[14] = (guess >> 8) ^ 1
        intermediate[15] = (guess & 0xFF) ^ 1
    for j in range(_BLOCK - 1 - len(intermediate), _BLOCK - 1 - count, -1):
        pad = _BLOCK - 1 - j
        tail = bytes(intermediate[i] ^ pad for i in range(j + 1, _BLOCK))
        times = [time(bytes(j) + bytes([g]) + tail, repeats) for g in range(256)]
        intermediate[j] = min(range(256), key=times.__getitem__) ^ pad
    plaintext = bytes(intermediate[i] ^ previous[i] for i in range(_BLOCK - count, _BLOCK))
    return Lucky13Result(plaintext=plaintext, queries=queries)
