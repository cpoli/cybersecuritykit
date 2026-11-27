r"""Private circuits in the probing model (Ishai, Sahai and Wagner, CRYPTO 2003).

Masking needs a security notion that does not depend on a leakage model.
Ishai, Sahai and Wagner let the adversary read the exact values of any
:math:`t` wires of the circuit, and call it secure if those values are
independent of the secrets. Each bit is split into :math:`d` shares with
:math:`a = a_0 \oplus \cdots \oplus a_{d-1}`, linear gates act share by share,
and an AND gate needs fresh randomness :math:`r_{ij}` for :math:`i < j`:

.. math::

   r_{ji} = (r_{ij} \oplus a_i b_j) \oplus a_j b_i, \qquad
   c_i = a_i b_i \oplus \bigoplus_{j \ne i} r_{ij},

so that :math:`c_0 \oplus \cdots \oplus c_{d-1} = ab`. The bracketing matters:
computing :math:`a_i b_j \oplus a_j b_i` first would put a wire that depends on
four shares into the circuit. The gadget resists :math:`t = d - 1` probes
(Barthe et al. 2016 sharpened ISW's original :math:`d = 2t + 1`).

:func:`probing_check` verifies this exhaustively for small :math:`d`: it
enumerates every sharing and every random coin for each of the four secret
inputs and compares the joint distributions of every set of :math:`t` wires.
"""

import itertools
import random
from collections import Counter
from collections.abc import Sequence
from functools import reduce
from operator import xor

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.sidechannel.core.base import ProbingResult

__all__: list[str] = ["GADGETS", "boolean_shares", "isw_and", "probing_check"]

GADGETS: tuple[str, ...] = ("isw", "naive")
"""tuple[str, ...]: The AND gadgets :func:`probing_check` knows: ISW and the
naive :math:`c_i = a_i (b_0 \\oplus \\cdots \\oplus b_{d-1})`, which recombines
:math:`b` on a single wire."""


def _check_shares(values: Sequence[int], name: str) -> None:
    if len(values) < 2:
        raise ValueError(f"{name} must have at least two shares")
    for v in values:
        _validation.integer(v, name)
        if v > 1:
            raise ValueError(f"{name} shares must be bits")


def boolean_shares(value: int, shares: int, *, seed: int = DEFAULT_SEED) -> tuple[int, ...]:
    """Split a bit into ``shares`` random bits whose XOR is ``value``.

    Examples
    --------
    >>> from cybersecuritykit import sidechannel
    >>> s = sidechannel.boolean_shares(1, 3, seed=4)
    >>> len(s), s[0] ^ s[1] ^ s[2]
    (3, 1)
    """
    _validation.integer(value, "value")
    if value > 1:
        raise ValueError("value must be a bit")
    _validation.integer(shares, "shares", minimum=2)
    _validation.seed(seed)
    rng = random.Random(seed)
    head = [rng.randrange(2) for _ in range(shares - 1)]
    return (*head, reduce(xor, head, value))


def _isw_wires(a: Sequence[int], b: Sequence[int], r: Sequence[int]) -> dict[str, int]:
    d = len(a)
    wires = {f"a{i}": a[i] for i in range(d)} | {f"b{i}": b[i] for i in range(d)}
    for i, j in itertools.product(range(d), repeat=2):
        wires[f"a{i}b{j}"] = a[i] & b[j]
    rr: dict[tuple[int, int], int] = {}
    for (i, j), coin in zip(itertools.combinations(range(d), 2), r, strict=True):
        rr[i, j] = wires[f"r{i}{j}"] = coin
        half = wires[f"r{i}{j}^a{i}b{j}"] = coin ^ a[i] & b[j]
        rr[j, i] = wires[f"r{j}{i}"] = half ^ a[j] & b[i]
    for i in range(d):
        acc, name = a[i] & b[i], f"a{i}b{i}"
        for j in range(d):
            if j != i:
                acc, name = acc ^ rr[i, j], f"{name}^r{i}{j}"
                wires[name] = acc
        wires[f"c{i}"] = acc
    return wires


def _naive_wires(a: Sequence[int], b: Sequence[int]) -> dict[str, int]:
    d = len(a)
    wires = {f"a{i}": a[i] for i in range(d)} | {f"b{i}": b[i] for i in range(d)}
    acc, name = b[0], "b0"
    for j in range(1, d):
        acc, name = acc ^ b[j], f"{name}^b{j}"
        wires[name] = acc
    for i in range(d):
        wires[f"c{i}"] = a[i] & acc
    return wires


def isw_and(a: Sequence[int], b: Sequence[int], *, seed: int = DEFAULT_SEED) -> tuple[int, ...]:
    """The ISW AND gadget on two sharings of the same length.

    Parameters
    ----------
    a, b : sequence of int
        Sharings of the two input bits, at least two shares each.
    seed : int
        Seed of the fresh randomness :math:`r_{ij}`.

    Returns
    -------
    tuple of int
        A sharing of :math:`a \\wedge b`.

    Examples
    --------
    >>> from cybersecuritykit import sidechannel
    >>> c = sidechannel.isw_and((1, 0, 0), (0, 1, 0))
    >>> c[0] ^ c[1] ^ c[2]
    1
    """
    _check_shares(a, "a")
    _check_shares(b, "b")
    if len(a) != len(b):
        raise ValueError("a and b must have the same number of shares")
    _validation.seed(seed)
    rng = random.Random(seed)
    d = len(a)
    wires = _isw_wires(a, b, [rng.randrange(2) for _ in range(d * (d - 1) // 2)])
    return tuple(wires[f"c{i}"] for i in range(d))


def probing_check(gadget: str, shares: int, probes: int) -> ProbingResult:
    """Exhaustively test an AND gadget against every set of ``probes`` wires.

    Parameters
    ----------
    gadget : str
        One of :data:`GADGETS`.
    shares : int
        Shares per input, 2 or 3 (the enumeration is exponential).
    probes : int
        Wires the adversary reads, at least 1.

    Returns
    -------
    ~cybersecuritykit.sidechannel.core.base.ProbingResult

    Examples
    --------
    >>> from cybersecuritykit import sidechannel
    >>> sidechannel.probing_check("isw", 3, 2).secure
    True
    >>> sidechannel.probing_check("naive", 3, 1).leaking_set
    ('b0^b1^b2',)
    """
    if gadget not in GADGETS:
        raise ValueError(f"gadget must be one of {GADGETS}")
    _validation.integer(shares, "shares", minimum=2)
    if shares > 3:
        raise ValueError("shares must be 2 or 3 for an exhaustive check")
    _validation.integer(probes, "probes", minimum=1)
    coins = shares * (shares - 1) // 2 if gadget == "isw" else 0
    runs: list[list[dict[str, int]]] = []
    for secret_a, secret_b in itertools.product((0, 1), repeat=2):
        tables = []
        for bits in itertools.product((0, 1), repeat=2 * (shares - 1) + coins):
            ha, hb, r = (
                bits[: shares - 1],
                bits[shares - 1 : 2 * shares - 2],
                bits[2 * shares - 2 :],
            )
            a = (*ha, reduce(xor, ha, secret_a))
            b = (*hb, reduce(xor, hb, secret_b))
            tables.append(_isw_wires(a, b, r) if gadget == "isw" else _naive_wires(a, b))
        runs.append(tables)
    names = sorted(runs[0][0])
    if probes > len(names):
        raise ValueError("probes must not exceed the number of wires")
    examined = 0
    for probe_set in itertools.combinations(names, probes):
        examined += 1
        first = Counter(tuple(w[n] for n in probe_set) for w in runs[0])
        for tables in runs[1:]:
            if Counter(tuple(w[n] for n in probe_set) for w in tables) != first:
                return ProbingResult(gadget, shares, probes, False, examined, probe_set)
    return ProbingResult(gadget, shares, probes, True, examined)
