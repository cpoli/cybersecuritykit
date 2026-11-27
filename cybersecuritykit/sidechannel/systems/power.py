r"""Simple and differential power analysis (Kocher, Jaffe and Jun, CRYPTO 1999).

A chip draws current in proportion to the bits it switches, so its power
trace is a running record of the data it handles. *Simple* power analysis
reads the operation sequence of one exponentiation off a single trace.
*Differential* power analysis needs no model of the trace at all: guess a key
byte, predict one bit of an intermediate value for every plaintext, split the
traces by that bit and subtract the means,

.. math::

   \Delta_k[t] = \overline{T[t] \mid b_k = 1} - \overline{T[t] \mid b_k = 0},

which shows a peak at the sample :math:`t` where the device handled the bit
only for the right guess :math:`k`. Correlation power analysis (Brier, Clavier
and Olivier, CHES 2004) replaces the one-bit split by Pearson's correlation
with the Hamming weight of the whole intermediate byte.

The simulated devices leak exactly the Hamming-weight model plus seeded
Gaussian noise; real traces need alignment, filtering and far more samples.
"""

import math
import operator
import random
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.protocols.core.base import RSAPrivateKey, RSAPublicKey
from cybersecuritykit.sidechannel.core.base import (
    ExponentRecoveryResult,
    KeyByteResult,
    PowerTraces,
)
from cybersecuritykit.sidechannel.utils.montgomery import montgomery_power, to_montgomery
from cybersecuritykit.sidechannel.utils.noise import check_noise, jitter
from cybersecuritykit.sidechannel.utils.statistics import centered, hamming_weight
from cybersecuritykit.symmetric.systems.aes import AES_SBOX

__all__: list[str] = [
    "LEAK_SAMPLES",
    "MULTIPLY_LEVEL",
    "SQUARE_LEVEL",
    "aes_power_traces",
    "cpa_attack",
    "dpa_attack",
    "modexp_power_trace",
    "spa_attack",
]

LEAK_SAMPLES = 32
"""int: Key-dependent samples of an AES trace: 16 AddRoundKey bytes, then 16 S-box outputs."""

SQUARE_LEVEL = 1.0
"""float: Mean power of a modular squaring in :func:`modexp_power_trace`."""

MULTIPLY_LEVEL = 1.6
"""float: Mean power of a modular multiplication, which loads a second operand."""

_OP_SAMPLES = 6
_GAP_SAMPLES = 2


def _check_key(key: bytes) -> None:
    _validation.byte_string(key, "key")
    if len(key) != 16:
        raise ValueError("key must be 16 bytes (AES-128)")


def _check_byte(byte: int) -> None:
    _validation.integer(byte, "byte")
    if byte > 15:
        raise ValueError("byte must be a key-byte position from 0 to 15")


def aes_power_traces(
    key: bytes,
    count: int,
    *,
    noise: float = 1.0,
    masked: bool = False,
    fixed: bytes | None = None,
    extra_samples: int = 8,
    seed: int = DEFAULT_SEED,
) -> PowerTraces:
    """Simulate the power traces of the first AES round on ``count`` plaintexts.

    Parameters
    ----------
    key : bytes
        The 16-byte AES-128 key inside the device.
    count : int
        Number of traces, at least 1.
    noise : float, default 1.0
        Standard deviation of the Gaussian noise on every sample.
    masked : bool, default False
        Whether the device applies first-order Boolean masking: every S-box
        output is XORed with a fresh random byte, and the device leaks the
        mask and the masked value instead of the value itself.
    fixed : bytes, optional
        Encrypt this 16-byte plaintext every time instead of random ones, the
        *fixed* class of a TVLA test.
    extra_samples : int, default 8
        Samples of unrelated switching activity appended to each trace.
    seed : int
        Seed of the plaintexts, masks and noise.

    Returns
    -------
    ~cybersecuritykit.sidechannel.core.base.PowerTraces

    Examples
    --------
    >>> from cybersecuritykit import sidechannel, symmetric
    >>> traces = sidechannel.aes_power_traces(bytes(16), 3, noise=0)
    >>> traces.count, traces.samples
    (3, 40)
    >>> traces.traces[0][16] == bin(symmetric.AES_SBOX[traces.plaintexts[0][0]]).count("1")
    True
    """
    _check_key(key)
    _validation.integer(count, "count", minimum=1)
    check_noise(noise)
    _validation.integer(extra_samples, "extra_samples")
    _validation.seed(seed)
    if fixed is not None:
        _validation.byte_string(fixed, "fixed")
        if len(fixed) != 16:
            raise ValueError("fixed must be a 16-byte plaintext")
    rng = random.Random(seed)
    plaintexts: list[bytes] = []
    traces: list[tuple[float, ...]] = []
    for _ in range(count):
        p = fixed if fixed is not None else rng.randbytes(16)
        x = [a ^ b for a, b in zip(p, key, strict=True)]
        y = [AES_SBOX[v] for v in x]
        if masked:
            masks = rng.randbytes(16)
            leak = [*masks, *(v ^ m for v, m in zip(y, masks, strict=True))]
        else:
            leak = [*x, *y]
        leak += [rng.randrange(256) for _ in range(extra_samples)]
        plaintexts.append(p)
        traces.append(tuple(hamming_weight(v) + jitter(rng, noise) for v in leak))
    return PowerTraces(tuple(plaintexts), tuple(traces))


def _columns(traces: PowerTraces) -> list[list[float]]:
    return [centered(column) for column in zip(*traces.traces, strict=True)]


def _dot(a: Sequence[float], b: Sequence[float]) -> float:
    return math.fsum(map(operator.mul, a, b))


def dpa_attack(traces: PowerTraces, byte: int, *, bit: int = 0) -> KeyByteResult:
    """Kocher's difference of means on one bit of the first-round S-box output.

    Parameters
    ----------
    traces : ~cybersecuritykit.sidechannel.core.base.PowerTraces
        Traces with known plaintexts, from :func:`aes_power_traces`.
    byte : int
        Key-byte position, 0 to 15.
    bit : int, default 0
        The selection bit of :math:`S(p \\oplus k)`, 0 (least significant) to 7.

    Returns
    -------
    ~cybersecuritykit.sidechannel.core.base.KeyByteResult
        Each guess scores the largest :math:`|\\Delta_k[t]|` over the trace.

    Examples
    --------
    >>> from cybersecuritykit import sidechannel
    >>> traces = sidechannel.aes_power_traces(bytes(range(16)), 300, noise=0.5)
    >>> sidechannel.dpa_attack(traces, 3).key_byte
    3
    """
    _check_byte(byte)
    _validation.integer(bit, "bit")
    if bit > 7:
        raise ValueError("bit must be from 0 to 7")
    columns = _columns(traces)
    n = traces.count
    scores: list[float] = []
    for k in range(256):
        select = [AES_SBOX[p[byte] ^ k] >> bit & 1 for p in traces.plaintexts]
        ones = sum(select)
        if ones in (0, n):
            scores.append(0.0)
            continue
        # Columns are centred, so the mean of the zero group is -sum1 / n0.
        sums = [_dot(select, col) for col in columns]
        scores.append(max(abs(s / ones + s / (n - ones)) for s in sums))
    return KeyByteResult(
        key_byte=max(range(256), key=scores.__getitem__), scores=tuple(scores), traces=n
    )


def cpa_attack(traces: PowerTraces, byte: int) -> KeyByteResult:
    """Correlation power analysis (Brier, Clavier and Olivier, 2004) on the S-box output.

    Parameters
    ----------
    traces : ~cybersecuritykit.sidechannel.core.base.PowerTraces
        Traces with known plaintexts.
    byte : int
        Key-byte position, 0 to 15.

    Returns
    -------
    ~cybersecuritykit.sidechannel.core.base.KeyByteResult
        Each guess scores the largest :math:`|\\rho|` between
        :math:`\\mathrm{HW}(S(p \\oplus k))` and any sample.

    Examples
    --------
    >>> from cybersecuritykit import sidechannel
    >>> traces = sidechannel.aes_power_traces(bytes(range(16)), 60, noise=1.0)
    >>> sidechannel.cpa_attack(traces, 7).key_byte
    7
    """
    _check_byte(byte)
    columns = _columns(traces)
    norms = [_dot(col, col) ** 0.5 for col in columns]
    scores: list[float] = []
    for k in range(256):
        h = centered([float(hamming_weight(AES_SBOX[p[byte] ^ k])) for p in traces.plaintexts])
        hn = _dot(h, h) ** 0.5
        best = 0.0
        for col, norm in zip(columns, norms, strict=True):
            if norm and hn:
                best = max(best, abs(_dot(h, col)) / (hn * norm))
        scores.append(best)
    return KeyByteResult(
        key_byte=max(range(256), key=scores.__getitem__), scores=tuple(scores), traces=traces.count
    )


def modexp_power_trace(
    private: RSAPrivateKey, message: int, *, noise: float = 0.1, seed: int = DEFAULT_SEED
) -> tuple[float, ...]:
    """The power trace of one square-and-multiply exponentiation :math:`m^d \\bmod n`.

    Each operation is a burst of six samples at :data:`SQUARE_LEVEL` or
    :data:`MULTIPLY_LEVEL`, followed by two idle samples at 0.

    Parameters
    ----------
    private : ~cybersecuritykit.protocols.core.base.RSAPrivateKey
        The key inside the device.
    message : int
        The input, in :math:`[0, n)`.
    noise : float, default 0.1
        Standard deviation of the noise on every sample.
    seed : int
        Seed of the noise.

    Returns
    -------
    tuple of float

    Examples
    --------
    >>> from cybersecuritykit import protocols, sidechannel
    >>> key = protocols.rsa_key(61, 53, e=17).private
    >>> len(sidechannel.modexp_power_trace(key, 42)) == 8 * (11 + bin(key.d).count("1") - 1)
    True
    """
    _validation.integer(message, "message")
    if message >= private.n:
        raise ValueError("message must be smaller than the modulus")
    check_noise(noise)
    _validation.seed(seed)
    rng = random.Random(seed)
    _, ops, _ = montgomery_power(to_montgomery(message, private.n), private.d, private.n)
    trace: list[float] = []
    for op in ops:
        level = SQUARE_LEVEL if op == "S" else MULTIPLY_LEVEL
        trace += [level + jitter(rng, noise) for _ in range(_OP_SAMPLES)]
        trace += [jitter(rng, noise) for _ in range(_GAP_SAMPLES)]
    return tuple(trace)


def spa_attack(public: RSAPublicKey, trace: tuple[float, ...]) -> ExponentRecoveryResult:
    """Read the private exponent off a single power trace.

    The trace is cut into bursts where it rises above a quarter of its peak level,
    the bursts are split into two clusters by mean power, and the louder
    cluster is taken to be the multiplications. A square followed by a
    multiply is a 1 bit, a square alone a 0 bit.

    Parameters
    ----------
    public : ~cybersecuritykit.protocols.core.base.RSAPublicKey
        Used only to check the result.
    trace : tuple of float
        From :func:`modexp_power_trace`.

    Returns
    -------
    ~cybersecuritykit.sidechannel.core.base.ExponentRecoveryResult
        ``margins`` holds each burst's mean power minus the cluster boundary.

    Examples
    --------
    >>> from cybersecuritykit import protocols, sidechannel
    >>> keys = protocols.rsa_keygen(64, seed=2)
    >>> trace = sidechannel.modexp_power_trace(keys.private, 1234, seed=1)
    >>> sidechannel.spa_attack(keys.public, trace).exponent == keys.private.d
    True
    """
    if not trace:
        raise ValueError("trace must not be empty")
    threshold = max(trace) / 4
    bursts: list[list[float]] = []
    inside = False
    for v in trace:
        if v > threshold:
            if not inside:
                bursts.append([])
            bursts[-1].append(v)
        inside = v > threshold
    levels = [sum(b) / len(b) for b in bursts]
    low, high = min(levels), max(levels)
    for _ in range(10):  # one-dimensional 2-means
        boundary = (low + high) / 2
        quiet = [v for v in levels if v <= boundary] or [low]
        loud = [v for v in levels if v > boundary] or [high]
        low, high = sum(quiet) / len(quiet), sum(loud) / len(loud)
    boundary = (low + high) / 2
    ops = "".join("M" if v > boundary else "S" for v in levels)
    exponent = 1
    for op in ops:
        exponent = exponent + 1 if op == "M" else 2 * exponent
    n = public.n
    success = all(pow(pow(m, exponent, n), public.e, n) == m for m in (2, 3, 5))
    return ExponentRecoveryResult(
        exponent=exponent,
        success=success,
        queries=1,
        operations=ops,
        margins=tuple(v - boundary for v in levels),
    )
