r"""Brumley and Boneh's remote timing attack on RSA-CRT (USENIX Security 2003).

An RSA-CRT server reduces the ciphertext modulo each prime, moves it into
Montgomery form and exponentiates. Schindler (2000) showed that the number
of extra reductions while multiplying by a base :math:`\bar g` grows with
:math:`\bar g / R`. Brumley and Boneh send :math:`u = g R^{-1} \bmod n`, so the
server's Montgomery form of :math:`u \bmod q` is :math:`g \bmod q` itself, and
they learn :math:`q` from the top bit down: with the known prefix of :math:`q`
in :math:`g` and the next bit set in :math:`g_{hi}`,

.. math::

   q_i = 0 \iff g < q \le g_{hi} \iff T(g) - T(g_{hi}) \text{ is large},

because :math:`g_{hi} \bmod q` is then tiny and its exponentiation fast. Each
query is averaged over a *neighbourhood* :math:`g, g + 1, \ldots` and repeated
samples to beat network noise.
"""

import random
from collections.abc import Callable

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.protocols.core.base import RSAPrivateKey, RSAPublicKey
from cybersecuritykit.sidechannel.core.base import FactorRecoveryResult
from cybersecuritykit.sidechannel.systems.timing import EXTRA_REDUCTION_COST
from cybersecuritykit.sidechannel.utils.montgomery import montgomery_power
from cybersecuritykit.sidechannel.utils.noise import check_noise, jitter

__all__: list[str] = ["brumley_boneh_attack", "crt_timing_server"]


def crt_timing_server(
    private: RSAPrivateKey, *, noise: float = 1.0, seed: int = DEFAULT_SEED
) -> Callable[[int], float]:
    """A simulated RSA-CRT decryption server that leaks its running time over a network.

    Parameters
    ----------
    private : ~cybersecuritykit.protocols.core.base.RSAPrivateKey
        The server's key.
    noise : float, default 1.0
        Standard deviation of the network jitter added to each response time.
    seed : int
        Seed of the jitter.

    Returns
    -------
    collections.abc.Callable
        Maps a ciphertext in :math:`[0, n)` to the simulated decryption time:
        one unit per Montgomery product in both half exponentiations plus
        :data:`~cybersecuritykit.sidechannel.systems.timing.EXTRA_REDUCTION_COST`
        per extra reduction.

    Examples
    --------
    >>> from cybersecuritykit import protocols, sidechannel
    >>> server = sidechannel.crt_timing_server(protocols.rsa_key(61, 53, e=17).private, noise=0)
    >>> server(1234) > 0
    True
    """
    check_noise(noise)
    _validation.seed(seed)
    rng = random.Random(seed)

    def server(c: int) -> float:
        _validation.integer(c, "c")
        if c >= private.n:
            raise ValueError("c must be smaller than the modulus")
        time = 0.0
        for r, d in ((private.p, private.dp), (private.q, private.dq)):
            base = ((c % r) << r.bit_length()) % r
            _, ops, extras = montgomery_power(base, d, r)
            time += len(ops) + EXTRA_REDUCTION_COST * extras
        return time + jitter(rng, noise)

    return server


def brumley_boneh_attack(
    public: RSAPublicKey,
    server: Callable[[int], float],
    *,
    neighborhood: int = 64,
    samples: int = 1,
) -> FactorRecoveryResult:
    """Factor the modulus by timing chosen ciphertexts against an RSA-CRT server.

    Both primes of ``protocols.rsa_keygen`` have half the modulus length and
    their top two bits set, so the search starts at ``0b11`` followed by
    zeros, stays below both primes and converges on the smaller one: a guess
    bit is 0 exactly when raising it jumps past a prime. Once the remaining
    unknown bits are too few for the neighbourhood to resolve, trial
    division finishes the job (the paper uses Coppersmith's lattice method
    after half the bits instead).

    Parameters
    ----------
    public : ~cybersecuritykit.protocols.core.base.RSAPublicKey
        The server's public key.
    server : collections.abc.Callable
        From :func:`crt_timing_server`.
    neighborhood : int, default 64
        Consecutive values :math:`g, g + 1, \\ldots` timed per guess.
    samples : int, default 1
        Repetitions of each query, to average out network noise.

    Returns
    -------
    ~cybersecuritykit.sidechannel.core.base.FactorRecoveryResult
        ``margins`` holds, per bit from the top, the calibrated threshold
        minus the observed gap :math:`T(g) - T(g_{hi})`: positive means 1.

    Examples
    --------
    >>> from cybersecuritykit import protocols, sidechannel
    >>> keys = protocols.rsa_keygen(64, seed=5)
    >>> server = sidechannel.crt_timing_server(keys.private, noise=1.0, seed=1)
    >>> result = sidechannel.brumley_boneh_attack(keys.public, server)
    >>> result.success, result.factor == min(keys.private.p, keys.private.q)
    (True, True)
    """
    _validation.integer(neighborhood, "neighborhood", minimum=1)
    _validation.integer(samples, "samples", minimum=1)
    n = public.n
    bits = n.bit_length() - n.bit_length() // 2
    r_inverse = pow(1 << bits, -1, n)
    queries = 0

    def timing(g: int) -> float:
        nonlocal queries
        total = 0.0
        for j in range(neighborhood):
            u = ((g + j) * r_inverse) % n
            for _ in range(samples):
                total += server(u)
        queries += neighborhood * samples
        return total / (neighborhood * samples)

    # Calibrate: a guess below both primes against one whose residues are tiny.
    q = 0b11 << (bits - 2)
    threshold = (timing(q) - timing(1 << (bits - 8))) / 5
    stop = min(neighborhood.bit_length() + 4, bits - 2)
    margins: list[float] = []
    for i in range(bits - 3, stop - 1, -1):
        margin = threshold - (timing(q) - timing(q | (1 << i)))
        margins.append(margin)
        if margin > 0:
            q |= 1 << i
    factor = next((q | x for x in range(1 << stop) if q | x > 1 and n % (q | x) == 0), 1)
    return FactorRecoveryResult(
        factor=factor, success=factor > 1, queries=queries, margins=tuple(margins)
    )
