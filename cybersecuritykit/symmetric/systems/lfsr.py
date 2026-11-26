"""Linear feedback shift registers and the Berlekamp-Massey algorithm (1969).

J. L. Massey, "Shift-register synthesis and BCH decoding", *IEEE Transactions
on Information Theory* 15(1), 122-127 (1969), turned Berlekamp's BCH decoder
into an algorithm that finds the shortest LFSR generating a given sequence.
A register of length :math:`L` with connection polynomial
:math:`C(x) = 1 + c_1 x + \\dots + c_L x^L` produces

.. math::

    s_n = c_1 s_{n-1} \\oplus c_2 s_{n-2} \\oplus \\dots \\oplus c_L s_{n-L},

and Berlekamp-Massey recovers :math:`L` and :math:`C` from any :math:`2L`
consecutive output bits. That is why a keystream generator must have a
linear complexity far beyond the amount of keystream an attacker can see.
"""

from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.symmetric.core.base import LinearComplexityResult

__all__ = ["berlekamp_massey", "lfsr_sequence"]


def _bits(values: Sequence[int], name: str) -> tuple[int, ...]:
    bits = tuple(values)
    for b in bits:
        if type(b) is not int or b not in (0, 1):
            raise ValueError(f"{name} must contain only bits 0 and 1")
    return bits


def lfsr_sequence(
    connection: Sequence[int], initial: Sequence[int], length: int
) -> tuple[int, ...]:
    """Run a Fibonacci LFSR with taps :math:`c_1, \\dots, c_L`.

    Parameters
    ----------
    connection : sequence of int
        Bits :math:`c_1, \\dots, c_L`, at least one.
    initial : sequence of int
        The first :math:`L` output bits :math:`s_0, \\dots, s_{L-1}`.
    length : int
        Number of output bits.

    Returns
    -------
    tuple of int
        :math:`s_0, \\dots, s_{\\mathrm{length}-1}`.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> symmetric.lfsr_sequence((0, 0, 1, 1), (1, 0, 0, 0), 8)
    (1, 0, 0, 0, 1, 0, 0, 1)
    """
    taps = _bits(connection, "connection")
    state = list(_bits(initial, "initial"))
    _validation.integer(length, "length")
    if not taps:
        raise ValueError("connection must have at least one tap")
    if len(taps) != len(state):
        raise ValueError("connection and initial must have the same length")
    while len(state) < length:
        n = len(state)
        bit = 0
        for i, c in enumerate(taps, start=1):
            bit ^= c & state[n - i]
        state.append(bit)
    return tuple(state[:length])


def berlekamp_massey(bits: Sequence[int]) -> LinearComplexityResult:
    """Find the shortest LFSR that generates ``bits``.

    Parameters
    ----------
    bits : sequence of int
        The observed sequence of 0s and 1s.

    Returns
    -------
    LinearComplexityResult

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> result = symmetric.berlekamp_massey((1, 0, 0, 0, 1, 0, 0, 1))
    >>> result.linear_complexity, result.connection
    (4, (1, 0, 0, 1, 1))
    """
    s = _bits(bits, "bits")
    c = b = 1  # polynomials over GF(2): bit i is the coefficient of x^i
    L = 0
    m = 1
    profile: list[int] = []
    for n in range(len(s)):
        d = s[n]
        for i in range(1, L + 1):
            d ^= (c >> i) & s[n - i]
        if not d:
            m += 1
        elif n >= 2 * L:
            c, b, L, m = c ^ (b << m), c, n + 1 - L, 1
        else:
            c ^= b << m
            m += 1
        profile.append(L)
    connection = tuple((c >> i) & 1 for i in range(L + 1))
    return LinearComplexityResult(L, connection, tuple(profile))
