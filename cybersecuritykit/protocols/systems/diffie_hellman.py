"""Toy Diffie-Hellman over a safe-prime group, the man in the middle, and discrete logs.

This is the package's one Diffie-Hellman implementation; the key-exchange,
TLS and Signal models build on it, and other domains may import it. The
interface is kept stable: :func:`dh_group`, :func:`dh_keypair`,
:func:`dh_shared_secret` and :func:`discrete_log`, with
:class:`~cybersecuritykit.protocols.core.base.DHGroup` and
:class:`~cybersecuritykit.protocols.core.base.DHKeyPair`.

Groups are toy-sized (64 bits by default) so that the discrete-logarithm
attacks finish. The mathematics of the exchange is taught in `blockchainkit's
history
<https://cpoli.github.io/blockchainkit/history/crypto_breakthroughs.html#diffie-hellman-agreeing-on-a-secret-over-a-public-channel>`__;
this module is about what goes wrong when the public values are not
authenticated.
"""

import functools
import math
import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.protocols.core.base import (
    DHGroup,
    DHKeyPair,
    DiscreteLogResult,
    MITMResult,
)
from cybersecuritykit.protocols.systems.rsa import rsa_keygen, rsa_sign, rsa_verify
from cybersecuritykit.protocols.utils.primes import safe_prime
from cybersecuritykit.protocols.utils.trace import encode_int, transcript

__all__: list[str] = [
    "dh_group",
    "dh_keypair",
    "dh_mitm",
    "dh_shared_secret",
    "discrete_log",
]


@functools.lru_cache(maxsize=64)
def _group(bits: int, seed: int) -> DHGroup:
    p = safe_prime(bits, random.Random(seed))
    return DHGroup(p=p, q=(p - 1) // 2, g=4)


def dh_group(bits: int = 64, *, seed: int = DEFAULT_SEED) -> DHGroup:
    """A safe prime :math:`p = 2q + 1` of ``bits`` bits with :math:`g = 4`.

    Four is a square, so it generates the subgroup of prime order :math:`q`
    (the quadratic residues), as RFC 3526-style groups do with
    :math:`g = 2`. Groups are cached, since finding a safe prime is the
    slow part.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> group = protocols.dh_group(32, seed=1)
    >>> group.bits, group.p == 2 * group.q + 1
    (32, True)
    """
    _validation.integer(bits, "bits", minimum=16)
    _validation.seed(seed)
    return _group(bits, seed)


def dh_keypair(
    group: DHGroup, *, private: int | None = None, seed: int = DEFAULT_SEED
) -> DHKeyPair:
    """A key pair :math:`(x, g^x \\bmod p)`, with :math:`x` drawn from ``seed`` unless given.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> protocols.dh_keypair(protocols.DHGroup(23, 11, 5), private=6).public
    8
    """
    if private is None:
        _validation.seed(seed)
        private = random.Random(seed).randrange(1, group.q)
    _validation.integer(private, "private", minimum=1)
    if private >= group.p - 1:
        raise ValueError("private exponent must be smaller than p - 1")
    return DHKeyPair(group, private, pow(group.g, private, group.p))


def dh_shared_secret(pair: DHKeyPair, other_public: int) -> int:
    """The shared secret :math:`y^x \\bmod p` from our pair and the peer's public value.

    Raises
    ------
    ValueError
        ``other_public`` is not in :math:`[2, p - 2]`; the values 0, 1 and
        :math:`p - 1` would force a secret the attacker can predict.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> alice = protocols.dh_keypair(protocols.DHGroup(23, 11, 5), private=6)
    >>> protocols.dh_shared_secret(alice, 19)
    2
    """
    _validation.integer(other_public, "other_public")
    if not 2 <= other_public <= pair.group.p - 2:
        raise ValueError("public value must lie in [2, p - 2]")
    return pow(other_public, pair.private, pair.group.p)


def dh_mitm(
    group: DHGroup | None = None, *, authenticated: bool = False, seed: int = DEFAULT_SEED
) -> MITMResult:
    """Run Diffie-Hellman with Mallory replacing both public values.

    Mallory sends Bob her own :math:`g^{m_1}` in place of Alice's
    :math:`g^a`, and Alice :math:`g^{m_2}` in place of Bob's :math:`g^b`, so
    she shares one secret with each. With ``authenticated=True`` each party
    signs its public value with a toy RSA key whose public half the peer
    already knows; Mallory cannot sign her substitutes, the signatures fail
    and the swap is detected.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> protocols.dh_mitm(seed=1).compromised
    True
    >>> protocols.dh_mitm(authenticated=True, seed=1).detected
    True
    """
    _validation.seed(seed)
    group = group if group is not None else dh_group()
    rng = random.Random(seed)
    alice, bob, mallory_a, mallory_b = (
        dh_keypair(group, seed=rng.randrange(2**32)) for _ in range(4)
    )
    a_secret = dh_shared_secret(alice, mallory_a.public)
    b_secret = dh_shared_secret(bob, mallory_b.public)
    mallory = (dh_shared_secret(mallory_a, alice.public), dh_shared_secret(mallory_b, bob.public))
    if not authenticated:
        messages = [
            ("A", "M", "g^a"),
            ("M", "B", "g^m1 (as A)"),
            ("B", "M", "g^b"),
            ("M", "A", "g^m2 (as B)"),
        ]
        return MITMResult(a_secret, b_secret, mallory, False, transcript(messages))
    alice_rsa = rsa_keygen(128, seed=rng.randrange(2**32))
    bob_rsa = rsa_keygen(128, seed=rng.randrange(2**32))
    alice_sig = rsa_sign(alice_rsa.private, encode_int(alice.public))
    bob_sig = rsa_sign(bob_rsa.private, encode_int(bob.public))
    # Mallory forwards the honest signatures next to her own values.
    bob_accepts = rsa_verify(alice_rsa.public, encode_int(mallory_b.public), alice_sig)
    alice_accepts = rsa_verify(bob_rsa.public, encode_int(mallory_a.public), bob_sig)
    messages = [
        ("A", "M", "g^a, sig_A(g^a)"),
        ("M", "B", "g^m1, sig_A(g^a)"),
        ("B", "M", "g^b, sig_B(g^b)"),
        ("M", "A", "g^m2, sig_B(g^b)"),
    ]
    detected = not (alice_accepts and bob_accepts)
    return MITMResult(a_secret, b_secret, mallory, detected, transcript(messages))


def discrete_log(group: DHGroup, h: int, *, budget: int = 10_000_000) -> DiscreteLogResult:
    """Shanks' baby-step giant-step search for :math:`x` with :math:`g^x \\equiv h`.

    With :math:`m = \\lceil \\sqrt{q} \\rceil`, it stores the baby steps
    :math:`g^j` for :math:`j < m`, then walks the giant steps
    :math:`h g^{-im}` until one matches, so :math:`x = im + j`. That is about
    :math:`2\\sqrt{q}` group operations, feasible for 40-bit groups and
    hopeless for 2048-bit ones, which is the arithmetic behind Logjam. The
    search stops after ``budget`` steps.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> group = protocols.dh_group(24, seed=2)
    >>> protocols.discrete_log(group, pow(group.g, 777, group.p)).exponent
    777
    """
    _validation.integer(h, "h", minimum=1)
    _validation.integer(budget, "budget", minimum=1)
    p, q, g = group.p, group.q, group.g
    m = math.isqrt(q - 1) + 1
    steps = 0
    baby: dict[int, int] = {}
    value = 1
    for j in range(m):
        if steps == budget:
            return DiscreteLogResult(None, steps, budget)
        baby.setdefault(value, j)
        value = value * g % p
        steps += 1
    stride = pow(g, -m, p)
    gamma = h % p
    for i in range(m):
        if steps == budget:
            return DiscreteLogResult(None, steps, budget)
        steps += 1
        if gamma in baby:
            return DiscreteLogResult((i * m + baby[gamma]) % q, steps, budget)
        gamma = gamma * stride % p
    return DiscreteLogResult(None, steps, budget)
