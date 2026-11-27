r"""Renyi differential privacy (2017).

I. Mironov, "Renyi differential privacy", *IEEE Computer Security
Foundations Symposium* (2017), 263-275. A mechanism is
:math:`(\alpha, \varepsilon)`-RDP if the Renyi divergence of order
:math:`\alpha > 1` between its output distributions on neighbouring data is
at most :math:`\varepsilon`:
:math:`D_\alpha(P \| Q) = \frac{1}{\alpha - 1} \ln \int p^\alpha q^{1 - \alpha}`.
RDP composes by adding :math:`\varepsilon` at each fixed order, the Gaussian
mechanism has the simple curve :math:`\alpha \Delta^2 / 2\sigma^2`, and any
order converts to :math:`(\varepsilon + \ln(1/\delta)/(\alpha - 1), \delta)`-DP.
Tracking a whole curve and taking the best order gives much tighter totals
than advanced composition.
"""

import math
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.privacy.core.base import RDPAccount

__all__ = ["gaussian_rdp", "laplace_rdp", "rdp_account", "rdp_to_dp"]


def _order(alpha: float) -> None:
    _validation.positive(alpha, "alpha")
    if alpha <= 1:
        raise ValueError("Renyi orders must exceed 1")


def _delta(delta: float) -> None:
    _validation.probability(delta, "delta")
    if delta in (0, 1):
        raise ValueError("delta must be strictly between 0 and 1")


def gaussian_rdp(alpha: float, sigma: float, sensitivity: float = 1.0) -> float:
    r"""RDP curve :math:`\alpha \Delta^2 / (2\sigma^2)` of the Gaussian mechanism.

    Parameters
    ----------
    alpha : float
        Order, greater than 1.
    sigma : float
        Noise standard deviation, positive.
    sensitivity : float, optional
        :math:`\ell_2` sensitivity :math:`\Delta`, positive.

    Returns
    -------
    float

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> privacy.gaussian_rdp(2.0, 1.0)
    1.0
    """
    _order(alpha)
    _validation.positive(sigma, "sigma")
    _validation.positive(sensitivity, "sensitivity")
    return alpha * sensitivity**2 / (2 * sigma**2)


def laplace_rdp(alpha: float, scale: float) -> float:
    r"""RDP curve of the Laplace mechanism with sensitivity 1 (Mironov, Table II).

    .. math::

        \frac{1}{\alpha - 1} \ln\left(\frac{\alpha}{2\alpha - 1} e^{(\alpha - 1)/b}
        + \frac{\alpha - 1}{2\alpha - 1} e^{-\alpha / b}\right)

    Parameters
    ----------
    alpha : float
        Order, greater than 1.
    scale : float
        Laplace scale :math:`b`, positive.

    Returns
    -------
    float
        Below the pure budget :math:`1/b`, which it approaches as
        :math:`\alpha \to \infty`.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> round(privacy.laplace_rdp(2.0, 1.0), 4)
    0.6191
    """
    _order(alpha)
    _validation.positive(scale, "scale")
    a, b = alpha, scale
    inner = a / (2 * a - 1) * math.exp((a - 1) / b) + (a - 1) / (2 * a - 1) * math.exp(-a / b)
    return math.log(inner) / (a - 1)


def rdp_to_dp(rdp_epsilon: float, alpha: float, delta: float) -> float:
    r"""Convert :math:`(\alpha, \varepsilon)`-RDP to :math:`\varepsilon + \ln(1/\delta)/(\alpha-1)`.

    Parameters
    ----------
    rdp_epsilon : float
        Renyi budget, non-negative.
    alpha : float
        Its order, greater than 1.
    delta : float
        Target :math:`\delta` in :math:`(0, 1)`.

    Returns
    -------
    float

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> round(privacy.rdp_to_dp(1.0, 11.0, 1e-5), 4)
    2.1513
    """
    if isinstance(rdp_epsilon, bool) or not isinstance(rdp_epsilon, (int, float)):
        raise TypeError("rdp_epsilon must be a real number")
    if not 0 <= rdp_epsilon < math.inf:
        raise ValueError("rdp_epsilon must be finite and non-negative")
    _order(alpha)
    _delta(delta)
    return rdp_epsilon + math.log(1 / delta) / (alpha - 1)


def rdp_account(
    rdp: Sequence[float], alphas: Sequence[float], steps: int, delta: float
) -> RDPAccount:
    """Compose ``steps`` copies of a mechanism's RDP curve and convert to DP.

    Parameters
    ----------
    rdp : sequence of float
        Per-step Renyi budget at each order.
    alphas : sequence of float
        The orders, each greater than 1, one per ``rdp`` value.
    steps : int
        Number of composed steps, at least 1.
    delta : float
        Target :math:`\\delta` in :math:`(0, 1)`.

    Returns
    -------
    RDPAccount

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> alphas = [2, 4, 8, 16, 32]
    >>> curve = [privacy.gaussian_rdp(a, 5.0) for a in alphas]
    >>> account = privacy.rdp_account(curve, alphas, 100, 1e-5)
    >>> account.alpha, round(account.epsilon, 2)
    (4, 11.84)
    """
    per_step = tuple(rdp)
    orders = tuple(alphas)
    if not orders or len(per_step) != len(orders):
        raise ValueError("need one Renyi budget per order and at least one order")
    _validation.integer(steps, "steps", minimum=1)
    composed = tuple(steps * r for r in per_step)
    epsilons = tuple(rdp_to_dp(r, a, delta) for r, a in zip(composed, orders, strict=False))
    best = min(range(len(orders)), key=epsilons.__getitem__)
    return RDPAccount(orders, composed, epsilons, epsilons[best], orders[best], steps, delta)
