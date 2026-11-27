"""Prime generation for the toy RSA and Diffie-Hellman groups.

Deterministic for a seeded :class:`random.Random`: the same seed always
gives the same primes, so every key in the package is reproducible.
"""

import random

from cybersecuritykit import _validation

__all__: list[str] = ["is_probable_prime", "random_prime", "safe_prime"]

_SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


def is_probable_prime(n: int) -> bool:
    """Miller-Rabin test with the first twelve primes as bases.

    These bases make the test deterministic for every :math:`n < 3.3 \\cdot
    10^{24}` (Sorenson and Webster, 2015) and leave a negligible error above.

    Examples
    --------
    >>> from cybersecuritykit.protocols.utils import is_probable_prime
    >>> [n for n in range(20) if is_probable_prime(n)]
    [2, 3, 5, 7, 11, 13, 17, 19]
    >>> is_probable_prime(561)  # a Carmichael number
    False
    """
    if type(n) is not int:
        raise TypeError(f"n must be an integer, not {type(n).__name__}")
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


def random_prime(bits: int, rng: random.Random) -> int:
    """A random prime of exactly ``bits`` bits with its top two bits set.

    Setting both top bits makes the product of two such primes exactly
    ``2 * bits`` bits long, the usual trick in RSA key generation.

    Examples
    --------
    >>> import random
    >>> from cybersecuritykit.protocols.utils import random_prime
    >>> random_prime(16, random.Random(0)).bit_length()
    16
    """
    _validation.integer(bits, "bits", minimum=3)
    while True:
        candidate = rng.getrandbits(bits) | (3 << (bits - 2)) | 1
        if is_probable_prime(candidate):
            return candidate


def safe_prime(bits: int, rng: random.Random) -> int:
    """A random safe prime :math:`p = 2q + 1` of exactly ``bits`` bits, :math:`q` prime.

    Examples
    --------
    >>> import random
    >>> from cybersecuritykit.protocols.utils import safe_prime
    >>> p = safe_prime(16, random.Random(0))
    >>> p.bit_length(), is_probable_prime((p - 1) // 2)
    (16, True)
    """
    _validation.integer(bits, "bits", minimum=4)
    while True:
        q = rng.getrandbits(bits - 1) | (1 << (bits - 2)) | 1
        if is_probable_prime(q) and is_probable_prime(2 * q + 1):
            return 2 * q + 1
