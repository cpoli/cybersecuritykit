"""Toy RSA, PKCS #1 v1.5 encryption padding, and Bleichenbacher's 1998 attack.

This is the package's one RSA implementation. Other domains (the side-channel
models in particular) import it, so its interface is kept stable:
:func:`rsa_key`, :func:`rsa_keygen`, :func:`rsa_encrypt`, :func:`rsa_decrypt`
(with or without the Chinese remainder theorem), :func:`rsa_sign` and
:func:`rsa_verify`, with keys as :class:`~cybersecuritykit.protocols.core.base.RSAPublicKey`
and :class:`~cybersecuritykit.protocols.core.base.RSAPrivateKey`.

Keys are toy-sized (128 bits by default) and the signature scheme is
hash-then-sign without padding, so none of this is safe for real use. RSA
itself is taught in `blockchainkit's history
<https://cpoli.github.io/blockchainkit/history/crypto_breakthroughs.html#rsa-and-the-public-trapdoor>`__;
this module covers what the protocols need.
"""

import hashlib
import math
import random
from collections.abc import Callable

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.protocols.core.base import (
    BleichenbacherResult,
    RSAKeyPair,
    RSAPrivateKey,
    RSAPublicKey,
)
from cybersecuritykit.protocols.utils.primes import is_probable_prime, random_prime

__all__: list[str] = [
    "bleichenbacher_attack",
    "pkcs1_conforming",
    "pkcs1_decrypt",
    "pkcs1_encrypt",
    "rsa_decrypt",
    "rsa_encrypt",
    "rsa_key",
    "rsa_keygen",
    "rsa_sign",
    "rsa_verify",
]


def rsa_key(p: int, q: int, *, e: int = 65537) -> RSAKeyPair:
    """Build an RSA key pair from two chosen primes.

    Parameters
    ----------
    p, q : int
        Distinct primes.
    e : int, default 65537
        Public exponent; must be invertible modulo :math:`(p - 1)(q - 1)`.

    Returns
    -------
    ~cybersecuritykit.protocols.core.base.RSAKeyPair
        With :math:`d = e^{-1} \\bmod (p - 1)(q - 1)` and the CRT values.

    Raises
    ------
    ValueError
        ``p`` and ``q`` are not distinct primes, or ``e`` is not invertible.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> keys = protocols.rsa_key(61, 53, e=17)
    >>> keys.public.n, keys.private.d
    (3233, 2753)
    """
    _validation.integer(p, "p", minimum=2)
    _validation.integer(q, "q", minimum=2)
    _validation.integer(e, "e", minimum=3)
    if p == q or not (is_probable_prime(p) and is_probable_prime(q)):
        raise ValueError("p and q must be distinct primes")
    phi = (p - 1) * (q - 1)
    if math.gcd(e, phi) != 1:
        raise ValueError("e must be invertible modulo (p - 1)(q - 1)")
    d = pow(e, -1, phi)
    private = RSAPrivateKey(
        n=p * q, e=e, d=d, p=p, q=q, dp=d % (p - 1), dq=d % (q - 1), q_inv=pow(q, -1, p)
    )
    return RSAKeyPair(private.public, private)


def rsa_keygen(bits: int = 128, *, e: int = 65537, seed: int = DEFAULT_SEED) -> RSAKeyPair:
    """Generate a toy RSA key pair with an exactly ``bits``-bit modulus.

    Two primes of ``bits // 2`` and ``bits - bits // 2`` bits, each with its
    top two bits set, are drawn from ``random.Random(seed)``; pairs for which
    ``e`` is not invertible are redrawn.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> keys = protocols.rsa_keygen(64, seed=1)
    >>> keys.public.bits
    64
    """
    _validation.integer(bits, "bits", minimum=16)
    _validation.seed(seed)
    rng = random.Random(seed)
    while True:
        p = random_prime(bits // 2, rng)
        q = random_prime(bits - bits // 2, rng)
        if p != q and math.gcd(e, (p - 1) * (q - 1)) == 1:
            return rsa_key(p, q, e=e)


def rsa_encrypt(public: RSAPublicKey, m: int) -> int:
    """Textbook RSA encryption :math:`c = m^e \\bmod n` of an integer :math:`0 \\le m < n`.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> protocols.rsa_encrypt(protocols.RSAPublicKey(3233, 17), 65)
    2790
    """
    _validation.integer(m, "m")
    if m >= public.n:
        raise ValueError("m must be smaller than the modulus")
    return pow(m, public.e, public.n)


def rsa_decrypt(private: RSAPrivateKey, c: int, *, crt: bool = False) -> int:
    """Textbook RSA decryption :math:`m = c^d \\bmod n`.

    With ``crt=True`` it computes :math:`m_p = c^{d_p} \\bmod p` and
    :math:`m_q = c^{d_q} \\bmod q` and recombines them with Garner's formula
    :math:`m = m_q + q \\cdot (q^{-1}(m_p - m_q) \\bmod p)`, about four times
    faster and the target of fault attacks.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> keys = protocols.rsa_key(61, 53, e=17)
    >>> c = 2790
    >>> protocols.rsa_decrypt(keys.private, c), protocols.rsa_decrypt(keys.private, c, crt=True)
    (65, 65)
    """
    _validation.integer(c, "c")
    if c >= private.n:
        raise ValueError("c must be smaller than the modulus")
    if not crt:
        return pow(c, private.d, private.n)
    m_p = pow(c, private.dp, private.p)
    m_q = pow(c, private.dq, private.q)
    return m_q + private.q * (private.q_inv * (m_p - m_q) % private.p)


def _digest(message: bytes, n: int) -> int:
    return int.from_bytes(hashlib.sha256(message).digest(), "big") % n


def rsa_sign(private: RSAPrivateKey, message: bytes) -> int:
    """Hash-then-sign: :math:`s = H(m)^d \\bmod n` with SHA-256 reduced modulo :math:`n`.

    There is no signature padding (real schemes use PSS), which is enough for
    the protocol models but not secure.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> keys = protocols.rsa_keygen(64, seed=1)
    >>> s = protocols.rsa_sign(keys.private, b"hello")
    >>> protocols.rsa_verify(keys.public, b"hello", s)
    True
    """
    _validation.byte_string(message, "message")
    return pow(_digest(message, private.n), private.d, private.n)


def rsa_verify(public: RSAPublicKey, message: bytes, signature: int) -> bool:
    """Check a :func:`rsa_sign` signature: :math:`s^e \\equiv H(m) \\pmod n`."""
    _validation.byte_string(message, "message")
    if type(signature) is not int or not 0 <= signature < public.n:
        return False
    return pow(signature, public.e, public.n) == _digest(message, public.n)


def pkcs1_encrypt(public: RSAPublicKey, message: bytes, *, seed: int = DEFAULT_SEED) -> int:
    """RSA encryption with PKCS #1 v1.5 padding (RFC 2313, section 8.1).

    The block is :math:`00\\,02\\,PS\\,00\\,M`, :math:`k` bytes long, where the
    padding string :math:`PS` is at least eight random non-zero bytes.

    Raises
    ------
    ValueError
        The message is longer than :math:`k - 11` bytes.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> keys = protocols.rsa_keygen(128, seed=1)
    >>> c = protocols.pkcs1_encrypt(keys.public, b"hi")
    >>> protocols.pkcs1_decrypt(keys.private, c)
    b'hi'
    """
    _validation.byte_string(message, "message")
    _validation.seed(seed)
    k = public.byte_length
    if len(message) > k - 11:
        raise ValueError(f"message too long: at most {k - 11} bytes for this key")
    rng = random.Random(seed)
    padding = bytes(rng.randrange(1, 256) for _ in range(k - 3 - len(message)))
    block = b"\x00\x02" + padding + b"\x00" + message
    return rsa_encrypt(public, int.from_bytes(block, "big"))


def _unpad(block: bytes) -> bytes | None:
    """Strip PKCS #1 v1.5 padding, or return None if the block is malformed."""
    if block[:2] != b"\x00\x02":
        return None
    separator = block.find(b"\x00", 2)
    return block[separator + 1 :] if separator >= 10 else None


def pkcs1_decrypt(private: RSAPrivateKey, c: int) -> bytes:
    """Decrypt and strip PKCS #1 v1.5 padding.

    Raises
    ------
    ValueError
        The decrypted block is not correctly padded. A server that lets the
        sender see this error, or its timing, is a padding oracle.
    """
    k = (private.n.bit_length() + 7) // 8
    message = _unpad(rsa_decrypt(private, c).to_bytes(k, "big"))
    if message is None:
        raise ValueError("invalid PKCS #1 v1.5 padding")
    return message


def pkcs1_conforming(private: RSAPrivateKey, c: int, *, strict: bool = False) -> bool:
    """The padding oracle: does ``c`` decrypt to a block starting :math:`00\\,02`?

    By default only the two leading bytes are checked, the most permissive
    oracle Bleichenbacher considered, which keeps the toy attack to tens of
    thousands of queries. ``strict=True`` also requires eight non-zero
    padding bytes and a zero separator, as :func:`pkcs1_decrypt` does.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> keys = protocols.rsa_keygen(128, seed=1)
    >>> protocols.pkcs1_conforming(keys.private, protocols.pkcs1_encrypt(keys.public, b"x"))
    True
    """
    k = (private.n.bit_length() + 7) // 8
    block = rsa_decrypt(private, c).to_bytes(k, "big")
    if strict:
        return _unpad(block) is not None
    return block[:2] == b"\x00\x02"


class _BudgetExhausted(Exception):
    """Raised inside :func:`bleichenbacher_attack` when the query budget runs out."""


def _ceil(a: int, b: int) -> int:
    return -(-a // b)


def bleichenbacher_attack(
    public: RSAPublicKey,
    ciphertext: int,
    oracle: Callable[[int], bool],
    *,
    max_queries: int = 1_000_000,
    seed: int = DEFAULT_SEED,
) -> BleichenbacherResult:
    """Recover a PKCS #1 v1.5 plaintext from a padding oracle (Bleichenbacher, 1998).

    Every conforming answer for :math:`c \\cdot s^e` tells the attacker that
    :math:`2B \\le m s \\bmod n < 3B` with :math:`B = 2^{8(k-2)}`, which cuts the
    set of possible :math:`m` into narrower intervals. Steps 1 (blinding),
    2a, 2b and 2c (searching for the next :math:`s`) and 3 (narrowing) follow
    the paper; step 4 stops when one value is left.

    Parameters
    ----------
    public : RSAPublicKey
        The victim's key.
    ciphertext : int
        The ciphertext to decrypt.
    oracle : callable
        Returns whether a ciphertext is PKCS conforming, for example
        ``lambda c: pkcs1_conforming(private, c)``.
    max_queries : int, default 1_000_000
        Give up after this many oracle calls.
    seed : int
        Seeds the blinding values of step 1.

    Returns
    -------
    BleichenbacherResult
        The plaintext, the query count and the interval widths per step.

    References
    ----------
    D. Bleichenbacher, "Chosen ciphertext attacks against protocols based on
    the RSA encryption standard PKCS #1", CRYPTO 1998, LNCS 1462, pp. 1-12.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> keys = protocols.rsa_keygen(96, seed=0)
    >>> c = protocols.pkcs1_encrypt(keys.public, b"!")
    >>> result = protocols.bleichenbacher_attack(
    ...     keys.public, c, lambda x: protocols.pkcs1_conforming(keys.private, x))
    >>> result.success, result.message
    (True, b'!')
    """
    _validation.integer(ciphertext, "ciphertext")
    _validation.integer(max_queries, "max_queries", minimum=1)
    _validation.seed(seed)
    n, e, k = public.n, public.e, public.byte_length
    B = 1 << (8 * (k - 2))
    queries = 0
    widths: list[float] = []

    def ask(base: int, s: int) -> bool:
        nonlocal queries
        if queries >= max_queries:
            raise _BudgetExhausted
        queries += 1
        return oracle(base * pow(s, e, n) % n)

    try:
        # Step 1: blinding, so that c0 = c * s0^e is conforming.
        rng = random.Random(seed)
        s0 = 1
        while not ask(ciphertext, s0):
            s0 = rng.randrange(2, n)
        c0 = ciphertext * pow(s0, e, n) % n
        intervals = [(2 * B, 3 * B - 1)]
        s = _ceil(n, 3 * B) - 1
        while True:
            if not widths or len(intervals) > 1:  # steps 2a and 2b
                s += 1
                while not ask(c0, s):
                    s += 1
            else:  # step 2c
                a, b = intervals[0]
                r = _ceil(2 * (b * s - 2 * B), n)
                s = 0
                while not s:
                    for candidate in range(_ceil(2 * B + r * n, b), _ceil(3 * B + r * n, a)):
                        if ask(c0, candidate):
                            s = candidate
                            break
                    r += 1
            intervals = _narrow(intervals, s, n, B)
            widths.append(math.log2(sum(hi - lo + 1 for lo, hi in intervals)))
            # Step 4: done when one value is left.
            if intervals[0][0] == intervals[-1][1]:
                m = intervals[0][0] * pow(s0, -1, n) % n
                message = _unpad(m.to_bytes(k, "big"))
                return BleichenbacherResult(True, m, message, queries, len(widths), tuple(widths))
    except _BudgetExhausted:
        return BleichenbacherResult(False, None, None, queries, len(widths), tuple(widths))


def _narrow(intervals: list[tuple[int, int]], s: int, n: int, B: int) -> list[tuple[int, int]]:
    """Step 3: keep the parts of each interval consistent with a conforming ``m * s``.

    Each candidate wrap count ``r`` gives the range :math:`[(2B + rn)/s, (3B - 1 + rn)/s]`.
    The ranges for one interval are disjoint because :math:`n > B`, and they
    lie inside disjoint parent intervals, so the result needs no merging.
    """
    narrowed = [
        (max(a, _ceil(2 * B + r * n, s)), min(b, (3 * B - 1 + r * n) // s))
        for a, b in intervals
        for r in range(_ceil(a * s - 3 * B + 1, n), (b * s - 2 * B) // n + 1)
    ]
    return sorted((lo, hi) for lo, hi in narrowed if lo <= hi)
