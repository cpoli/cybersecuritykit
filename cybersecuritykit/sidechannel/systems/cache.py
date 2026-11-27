r"""Bernstein's cache-timing attack on table-based AES (2005).

Fast AES software looks up tables indexed by :math:`p_i \oplus k_i` in the
first round. Whether a lookup hits the cache depends on the index, its cache
line and whatever else the machine is doing, so the encryption time carries a
small, *index-dependent* term :math:`f_i(p_i \oplus k_i)`. Bernstein did not
model :math:`f_i`; he measured it. On a reference machine with a known key
:math:`k'` he recorded the mean time :math:`R_i[v]` for each plaintext byte
value :math:`v`, on the target the profile :math:`T_i[v]`, and ranked each
guess :math:`g` for :math:`k_i` by how well the two profiles line up:

.. math::

   \mathrm{score}_i(g) = \sum_v R_i[v \oplus g \oplus k'_i]\, T_i[v].

Line-sized effects only pin down the high bits of each key byte, which is
why the attack ranks candidates rather than always naming one.
Osvik, Shamir and Tromer's prime+probe (2005) instead fills the cache itself
and times its own accesses; it is covered in prose on the history page.

The simulated devices time only the first-round lookups; the effect sizes are
drawn once from ``machine`` so that reference and target behave alike.
"""

import math
import random
from collections.abc import Callable

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.sidechannel.core.base import CacheTimingResult, KeyByteResult
from cybersecuritykit.sidechannel.systems.power import _check_key
from cybersecuritykit.sidechannel.utils.noise import check_noise, jitter

__all__: list[str] = ["bernstein_attack", "cache_timing_device", "timing_profile"]

_LINE_EFFECT = 1.0
_ENTRY_EFFECT = 0.5


def _delays(machine: int) -> list[list[float]]:
    rng = random.Random(machine)
    table = []
    for _ in range(16):
        lines = [rng.gauss(0.0, _LINE_EFFECT) for _ in range(16)]
        table.append([lines[v >> 4] + rng.gauss(0.0, _ENTRY_EFFECT) for v in range(256)])
    return table


def cache_timing_device(
    key: bytes, *, machine: int = 0, noise: float = 1.0, seed: int = DEFAULT_SEED
) -> Callable[[bytes], float]:
    """A simulated AES server that leaks first-round table-lookup timings.

    Parameters
    ----------
    key : bytes
        The 16-byte AES-128 key.
    machine : int, default 0
        Seed of the hardware's cache behaviour, shared by machines of the
        same model.
    noise : float, default 1.0
        Standard deviation of the per-measurement timing noise.
    seed : int
        Seed of the noise.

    Returns
    -------
    collections.abc.Callable
        Maps a 16-byte plaintext to its encryption time,
        :math:`\\sum_i f_i(p_i \\oplus k_i)` plus noise, in arbitrary units.

    Examples
    --------
    >>> from cybersecuritykit import sidechannel
    >>> device = sidechannel.cache_timing_device(bytes(16), noise=0)
    >>> device(bytes(16)) == device(bytes(16))
    True
    """
    _check_key(key)
    _validation.seed(machine)
    check_noise(noise)
    _validation.seed(seed)
    delays = _delays(machine)
    rng = random.Random(seed)

    def measure(plaintext: bytes) -> float:
        _validation.byte_string(plaintext, "plaintext")
        if len(plaintext) != 16:
            raise ValueError("plaintext must be one 16-byte block")
        total = math.fsum(row[p ^ k] for row, p, k in zip(delays, plaintext, key, strict=True))
        return total + jitter(rng, noise)

    return measure


def timing_profile(
    device: Callable[[bytes], float], measurements: int, *, seed: int = DEFAULT_SEED
) -> tuple[tuple[float, ...], ...]:
    """Mean encryption time for each byte position and plaintext byte value.

    Parameters
    ----------
    device : collections.abc.Callable
        A timing device from :func:`cache_timing_device`.
    measurements : int
        Random plaintexts to time, at least 1.
    seed : int
        Seed of the plaintexts.

    Returns
    -------
    tuple of tuple of float
        ``profile[i][v]``: the mean time over plaintexts with :math:`p_i = v`,
        minus the overall mean (``0.0`` for values never seen).

    Examples
    --------
    >>> from cybersecuritykit import sidechannel
    >>> profile = sidechannel.timing_profile(sidechannel.cache_timing_device(bytes(16)), 512)
    >>> len(profile), len(profile[0])
    (16, 256)
    """
    _validation.integer(measurements, "measurements", minimum=1)
    _validation.seed(seed)
    rng = random.Random(seed)
    sums = [[0.0] * 256 for _ in range(16)]
    counts = [[0] * 256 for _ in range(16)]
    total = 0.0
    for _ in range(measurements):
        p = rng.randbytes(16)
        t = device(p)
        total += t
        for i, v in enumerate(p):
            sums[i][v] += t
            counts[i][v] += 1
    overall = total / measurements
    return tuple(
        tuple(s / c - overall if c else 0.0 for s, c in zip(row_s, row_c, strict=True))
        for row_s, row_c in zip(sums, counts, strict=True)
    )


def bernstein_attack(
    reference: Callable[[bytes], float],
    reference_key: bytes,
    target: Callable[[bytes], float],
    *,
    measurements: int = 1 << 15,
    seed: int = DEFAULT_SEED,
) -> CacheTimingResult:
    """Recover an AES key by correlating timing profiles of a reference and a target machine.

    Parameters
    ----------
    reference : collections.abc.Callable
        A timing device of the same model whose key the attacker knows.
    reference_key : bytes
        That key.
    target : collections.abc.Callable
        The victim's timing device.
    measurements : int, default 32768
        Encryptions timed on each device.
    seed : int
        Seed of the attacker's random plaintexts.

    Returns
    -------
    ~cybersecuritykit.sidechannel.core.base.CacheTimingResult

    Examples
    --------
    >>> from cybersecuritykit import sidechannel
    >>> secret = bytes(range(16))
    >>> result = sidechannel.bernstein_attack(
    ...     sidechannel.cache_timing_device(bytes(16), seed=1),
    ...     bytes(16),
    ...     sidechannel.cache_timing_device(secret, seed=2),
    ...     measurements=8192,
    ... )
    >>> max(result.ranks(secret)) < 8
    True
    """
    _check_key(reference_key)
    ref = timing_profile(reference, measurements, seed=seed)
    tgt = timing_profile(target, measurements, seed=seed + 1)
    guesses = []
    for i in range(16):
        r, t, k0 = ref[i], tgt[i], reference_key[i]
        scores = tuple(math.fsum(r[v ^ g ^ k0] * t[v] for v in range(256)) for g in range(256))
        guesses.append(
            KeyByteResult(
                key_byte=max(range(256), key=scores.__getitem__), scores=scores, traces=measurements
            )
        )
    return CacheTimingResult(
        key=bytes(g.key_byte for g in guesses), guesses=tuple(guesses), measurements=measurements
    )
