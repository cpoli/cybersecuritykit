"""Zipf's law in password frequencies (Wang et al., 2017).

D. Wang, H. Cheng, P. Wang, X. Huang and G. Jian, "Zipf's law in
passwords", *IEEE Transactions on Information Forensics and Security*
12(11), 2776-2791 (2017). Across leaked corpora the frequency of the
:math:`r`-th most popular password follows :math:`f_r = C / r^s` with
:math:`s` between about 0.5 and 0.9, so a few passwords carry much of the
mass and an online attacker's first guesses pay off disproportionately.
Wang et al. fit the law by least squares on the log-log rank-frequency
plot after dropping the rarest passwords; the toy does the same on synthetic
corpora.
"""

import math
from collections.abc import Iterable

from cybersecuritykit import _validation
from cybersecuritykit.auth.core.base import ZipfFit

__all__ = ["zipf_fit"]


def zipf_fit(counts: Iterable[int], *, min_count: int = 1) -> ZipfFit:
    """Fit :math:`\\log f_r = \\log C - s \\log r` by least squares.

    Parameters
    ----------
    counts : iterable of int
        Positive counts, one per distinct password, in any order.
    min_count : int, optional
        Drop passwords seen fewer times than this, as Wang et al. do.

    Returns
    -------
    ZipfFit
        The exponent :math:`s`, the constant :math:`C`, :math:`R^2` and the ranks fitted.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> fit = auth.zipf_fit([1000, 500, 333, 250, 200])
    >>> round(fit.exponent, 3)
    1.0
    """
    _validation.integer(min_count, "min_count", minimum=1)
    values = sorted(counts, reverse=True)
    for c in values:
        _validation.integer(c, "counts", minimum=1)
    values = [c for c in values if c >= min_count]
    if len(values) < 2:
        raise ValueError("at least two ranks must reach min_count")
    xs = [math.log(r) for r in range(1, len(values) + 1)]
    ys = [math.log(c) for c in values]
    n = len(xs)
    mx, my = sum(xs) / n, sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True))
    syy = sum((y - my) ** 2 for y in ys)
    if syy == 0:
        raise ValueError("counts must not all be equal")
    slope = sxy / sxx
    return ZipfFit(-slope, math.exp(my - slope * mx), sxy * sxy / (sxx * syy), n)
