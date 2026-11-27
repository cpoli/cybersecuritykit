r"""Kocher's timing attack on modular exponentiation (CRYPTO 1996).

A device computes :math:`m^d \bmod n` by left-to-right square-and-multiply on
Montgomery products. Each product costs one time unit plus one more when its
final subtraction runs, and that subtraction depends on the data. The
attacker knows the bits of :math:`d` above position :math:`i`, so it can
replay the computation up to there for every message it timed. It then splits
the messages by whether the *next* square would need the extra reduction under
each hypothesis for bit :math:`i`: only the true hypothesis predicts a real
operation, so only its split separates the mean times (Dhem et al., 1998,
made this partition concrete for Montgomery).
"""

import random
from collections.abc import Callable

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.protocols.core.base import RSAPrivateKey, RSAPublicKey
from cybersecuritykit.sidechannel.core.base import ExponentRecoveryResult
from cybersecuritykit.sidechannel.utils.montgomery import (
    montgomery_power,
    montgomery_product,
    to_montgomery,
)
from cybersecuritykit.sidechannel.utils.noise import check_noise, jitter
from cybersecuritykit.sidechannel.utils.statistics import mean

__all__: list[str] = ["kocher_timing_attack", "modexp_timing_device"]

EXTRA_REDUCTION_COST = 1.0
"""float: Time units an extra reduction adds to a Montgomery product, which itself costs 1."""


def modexp_timing_device(
    private: RSAPrivateKey, *, noise: float = 1.0, seed: int = DEFAULT_SEED
) -> Callable[[int], float]:
    """A simulated device that reports how long :math:`m^d \\bmod n` took.

    Parameters
    ----------
    private : ~cybersecuritykit.protocols.core.base.RSAPrivateKey
        The key inside the device; it exponentiates with ``private.d``.
    noise : float, default 1.0
        Standard deviation of Gaussian measurement noise, in time units.
    seed : int
        Seed of the noise.

    Returns
    -------
    collections.abc.Callable
        Maps a message in :math:`[0, n)` to its simulated running time: one
        unit per product plus ``EXTRA_REDUCTION_COST`` per extra reduction.

    Examples
    --------
    >>> from cybersecuritykit import protocols, sidechannel
    >>> device = sidechannel.modexp_timing_device(protocols.rsa_key(61, 53, e=17).private, noise=0)
    >>> device(42) >= 11
    True
    """
    check_noise(noise)
    _validation.seed(seed)
    rng = random.Random(seed)
    n, d = private.n, private.d

    def device(m: int) -> float:
        _validation.integer(m, "m")
        if m >= n:
            raise ValueError("m must be smaller than the modulus")
        _, ops, extras = montgomery_power(to_montgomery(m, n), d, n)
        return len(ops) + EXTRA_REDUCTION_COST * extras + jitter(rng, noise)

    return device


def kocher_timing_attack(
    public: RSAPublicKey,
    device: Callable[[int], float],
    *,
    messages: int = 2000,
    seed: int = DEFAULT_SEED,
) -> ExponentRecoveryResult:
    """Recover the private exponent bit by bit from running times alone.

    Parameters
    ----------
    public : ~cybersecuritykit.protocols.core.base.RSAPublicKey
        The device's public key, used to replay the computation and to test
        each candidate exponent.
    device : collections.abc.Callable
        From :func:`modexp_timing_device`.
    messages : int, default 2000
        Random messages to time, each once.
    seed : int
        Seed of the attacker's message choice.

    Returns
    -------
    ~cybersecuritykit.sidechannel.core.base.ExponentRecoveryResult
        ``margins`` holds, per bit, the mean-time gap of the 1-hypothesis
        split minus that of the 0-hypothesis split.

    Examples
    --------
    >>> from cybersecuritykit import protocols, sidechannel
    >>> keys = protocols.rsa_keygen(32, seed=3)
    >>> device = sidechannel.modexp_timing_device(keys.private, noise=0.5, seed=1)
    >>> result = sidechannel.kocher_timing_attack(keys.public, device)
    >>> result.success, result.exponent == keys.private.d
    (True, True)
    """
    _validation.integer(messages, "messages", minimum=2)
    _validation.seed(seed)
    rng = random.Random(seed)
    n, e = public.n, public.e
    ms = [rng.randrange(2, n) for _ in range(messages)]
    times = [device(m) for m in ms]
    bases = [to_montgomery(m, n) for m in ms]
    states = list(bases)  # top bit of d is 1: the device starts from m
    exponent = 1
    margins: list[float] = []

    def works(d: int) -> bool:
        return all(pow(pow(m, d, n), e, n) == m for m in ms[:3])

    def gap(operands: list[int]) -> float:
        slow = [t for t, x in zip(times, operands, strict=True) if montgomery_product(x, x, n)[1]]
        fast = [
            t for t, x in zip(times, operands, strict=True) if not montgomery_product(x, x, n)[1]
        ]
        if not slow or not fast:
            return 0.0
        return mean(slow) - mean(fast)

    for _ in range(n.bit_length()):
        if works(exponent):
            break
        if works(2 * exponent) or works(2 * exponent + 1):
            exponent = 2 * exponent + (not works(2 * exponent))
            margins.append(1.0 if exponent & 1 else -1.0)
            break
        squared = [montgomery_product(x, x, n)[0] for x in states]
        multiplied = [montgomery_product(x, b, n)[0] for x, b in zip(squared, bases, strict=True)]
        margin = gap(multiplied) - gap(squared)
        margins.append(margin)
        bit = margin > 0
        exponent = 2 * exponent + bit
        states = multiplied if bit else squared
    return ExponentRecoveryResult(
        exponent=exponent,
        success=works(exponent),
        queries=messages,
        margins=tuple(margins),
    )
