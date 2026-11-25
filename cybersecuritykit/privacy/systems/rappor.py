r"""RAPPOR: randomized aggregatable privacy-preserving ordinal responses (2014).

U. Erlingsson, V. Pihur and A. Korolova, "RAPPOR: randomized aggregatable
privacy-preserving ordinal response", *ACM CCS* (2014), 1054-1067. Chrome
used it to learn the distribution of users' home pages without collecting
any one user's. Each client hashes its string into a :math:`k`-bit Bloom
filter with :math:`h` hash functions, then applies two rounds of randomized
response: a *permanent* one (each bit becomes 1 or 0 with probability
:math:`f/2` each, and is kept otherwise), memoized so repeated reports
cannot be averaged away, and an *instantaneous* one (report 1 with
probability :math:`q` for a 1 bit, :math:`p` for a 0 bit). The server
debiases the bit counts and regresses them on the candidates' Bloom filters.
This is *local* differential privacy: the curator is never trusted.

The teaching version sends one report per client, uses a single cohort, and
decodes by ordinary least squares instead of the paper's LASSO and
significance tests.
"""

import hashlib
import math
import random
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.privacy.core.base import RapporEstimate, RapporReports
from cybersecuritykit.privacy.utils.linear import least_squares

__all__ = ["bloom_filter", "rappor_decode", "rappor_encode"]


def bloom_filter(value: str, bits: int, hashes: int) -> int:
    """Hash ``value`` into a ``bits``-bit Bloom filter with ``hashes`` SHA-256 functions.

    Parameters
    ----------
    value : str
    bits : int
        Filter size, at least 1.
    hashes : int
        Number of hash functions, at least 1.

    Returns
    -------
    int
        The filter as a bit mask.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> bin(privacy.bloom_filter("home.test", 16, 2)).count("1") <= 2
    True
    """
    if not isinstance(value, str):
        raise TypeError("value must be a string")
    _validation.integer(bits, "bits", minimum=1)
    _validation.integer(hashes, "hashes", minimum=1)
    mask = 0
    for i in range(hashes):
        digest = hashlib.sha256(f"{i}:{value}".encode()).digest()
        mask |= 1 << (int.from_bytes(digest, "big") % bits)
    return mask


def rappor_encode(
    values: Sequence[str],
    *,
    bits: int = 32,
    hashes: int = 2,
    f: float = 0.5,
    p: float = 0.5,
    q: float = 0.75,
    seed: int = DEFAULT_SEED,
) -> RapporReports:
    r"""Produce one RAPPOR report per client value.

    Parameters
    ----------
    values : sequence of str
        Each client's private string, at least one.
    bits, hashes : int, optional
        Bloom filter size and hash count.
    f : float, optional
        Permanent noise in :math:`[0, 1)`.
    p, q : float, optional
        Instantaneous reporting probabilities, :math:`p \ne q`.
    seed : int, optional

    Returns
    -------
    RapporReports

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> reports = privacy.rappor_encode(["home.test"] * 3, bits=16, seed=1)
    >>> len(reports.reports), round(reports.epsilon, 3)
    (3, 4.394)
    """
    clients = tuple(values)
    if not clients:
        raise ValueError("values must not be empty")
    _validation.probability(f, "f")
    _validation.probability(p, "p")
    _validation.probability(q, "q")
    if f == 1 or p == q:
        raise ValueError("f = 1 or p = q makes the reports independent of the data")
    _validation.seed(seed)
    rng = random.Random(seed)
    reports = []
    for value in clients:
        bloom = bloom_filter(value, bits, hashes)
        report = 0
        for i in range(bits):
            u = rng.random()
            permanent = 1 if u < f / 2 else 0 if u < f else (bloom >> i) & 1
            if rng.random() < (q if permanent else p):
                report |= 1 << i
        reports.append(report)
    epsilon = math.inf if f == 0 else 2 * hashes * math.log((1 - f / 2) / (f / 2))
    return RapporReports(bits, hashes, f, p, q, tuple(reports), epsilon)


def rappor_decode(reports: RapporReports, candidates: Sequence[str]) -> RapporEstimate:
    r"""Estimate how many clients hold each candidate string.

    Each bit count :math:`c_i` is debiased to
    :math:`t_i = \frac{c_i - (p + \frac12 fq - \frac12 fp)N}{(1 - f)(q - p)}`,
    then :math:`t \approx X\beta` is solved by least squares, where column
    :math:`j` of :math:`X` is candidate :math:`j`'s Bloom filter.

    Parameters
    ----------
    reports : RapporReports
    candidates : sequence of str
        Strings the server tests for, at least one.

    Returns
    -------
    RapporEstimate

    Raises
    ------
    ValueError
        No candidates, or candidates whose Bloom filters are linearly
        dependent and so cannot be told apart.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> reports = privacy.rappor_encode(["a.test"] * 5, f=0.0, p=0.0, q=1.0)
    >>> [round(e) for e in privacy.rappor_decode(reports, ["a.test", "b.test"]).estimates]
    [5, 0]
    """
    names = tuple(candidates)
    if not names:
        raise ValueError("candidates must not be empty")
    k, f, p, q = reports.bits, reports.f, reports.p, reports.q
    n = len(reports.reports)
    counts = tuple(sum((r >> i) & 1 for r in reports.reports) for i in range(k))
    t = tuple((c - (p + f * q / 2 - f * p / 2) * n) / ((1 - f) * (q - p)) for c in counts)
    filters = [bloom_filter(name, k, reports.hashes) for name in names]
    design = [[float((m >> i) & 1) for m in filters] for i in range(k)]
    try:
        beta = least_squares(design, t)
    except ValueError:
        raise ValueError("the Bloom filters cannot distinguish the candidates") from None
    return RapporEstimate(names, counts, t, beta)
