"""Toy RSA with full-domain-hash signatures, just enough to sign WebAuthn assertions.

R. L. Rivest, A. Shamir and L. Adleman, "A Method for Obtaining Digital
Signatures and Public-Key Cryptosystems", CACM 21(2), 1978; M. Bellare and
P. Rogaway, "The Exact Security of Digital Signatures: How to Sign with RSA
and Rabin", EUROCRYPT 1996 (full-domain hash). Primes come from a seeded
Miller-Rabin search and moduli are far too small for real use; there is no
padding beyond hashing the message with SHA-256.
"""

import hashlib
import random

from cybersecuritykit import _validation
from cybersecuritykit.auth.core.base import RSAKeyPair
from cybersecuritykit.constants import DEFAULT_SEED

__all__ = ["is_probable_prime", "rsa_keypair", "rsa_sign", "rsa_verify"]

_SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
_E = 65537


def is_probable_prime(n: int) -> bool:
    """Miller-Rabin with the first twelve prime bases, exact for ``n < 3.3e24``.

    Examples
    --------
    >>> from cybersecuritykit.auth.utils import rsa
    >>> rsa.is_probable_prime(2**61 - 1), rsa.is_probable_prime(561)
    (True, False)
    """
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    for a in _SMALL_PRIMES:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(rng: random.Random, bits: int, avoid: int = 0) -> int:
    while True:
        candidate = rng.getrandbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if candidate != avoid and is_probable_prime(candidate) and (candidate - 1) % _E:
            return candidate


def rsa_keypair(bits: int = 256, *, seed: int = DEFAULT_SEED) -> RSAKeyPair:
    """Generate a toy RSA key with a ``bits``-bit modulus and :math:`e = 65537`.

    Parameters
    ----------
    bits : int, optional
        Modulus size, at least 32.
    seed : int, optional
        Seed of the prime search.

    Returns
    -------
    RSAKeyPair
        The key pair.

    Examples
    --------
    >>> from cybersecuritykit.auth.utils import rsa
    >>> rsa.rsa_keypair(seed=1).n.bit_length()
    256
    """
    _validation.integer(bits, "bits", minimum=32)
    _validation.seed(seed)
    rng = random.Random(seed)
    half = bits // 2
    p = _prime(rng, half)
    q = _prime(rng, bits - half, avoid=p)
    n = p * q
    return RSAKeyPair(n, _E, pow(_E, -1, (p - 1) * (q - 1)))


def _digest(message: bytes, n: int) -> int:
    return int.from_bytes(hashlib.sha256(message).digest(), "big") % n


def rsa_sign(key: RSAKeyPair, message: bytes) -> int:
    """Sign :math:`H(m)^d \\bmod n` with :math:`H` = SHA-256.

    Examples
    --------
    >>> from cybersecuritykit.auth.utils import rsa
    >>> key = rsa.rsa_keypair(seed=1)
    >>> rsa.rsa_verify(key.n, key.e, b"hi", rsa.rsa_sign(key, b"hi"))
    True
    """
    _validation.byte_string(message, "message")
    return pow(_digest(message, key.n), key.d, key.n)


def rsa_verify(n: int, e: int, message: bytes, signature: int) -> bool:
    """Check :math:`s^e \\equiv H(m) \\pmod n` for a signature in ``[0, n)``."""
    _validation.byte_string(message, "message")
    return 0 <= signature < n and pow(signature, e, n) == _digest(message, n)
