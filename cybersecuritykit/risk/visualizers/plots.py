"""Matplotlib figures for :mod:`cybersecuritykit.risk`.

Not imported by the subpackage, so ``import cybersecuritykit`` stays stdlib-only.
"""

from __future__ import annotations

import math
from collections.abc import Sequence

import matplotlib.pyplot as plt
from matplotlib.axes import Axes

from cybersecuritykit.risk.core.base import (
    AttackTreeResult,
    BreachFit,
    EPSSResult,
    FAIRResult,
    InsuranceResult,
    KillChainResult,
    StackelbergResult,
    VulnerabilityWindow,
)
from cybersecuritykit.risk.systems.gordon_loeb import breach_probability, gordon_loeb

__all__ = [
    "plot_attack_scenarios",
    "plot_breach_sizes",
    "plot_claims_distribution",
    "plot_coverage_efficiency",
    "plot_gordon_loeb",
    "plot_kill_chain",
    "plot_loss_exceedance",
    "plot_stackelberg_coverage",
    "plot_vulnerability_window",
]

_OBSERVED = "#2563eb"
_REFERENCE = "#94a3b8"
_HIGHLIGHT = "#dc2626"


def _axes(ax: Axes | None) -> Axes:
    if ax is None:
        _, ax = plt.subplots()
    return ax


def plot_attack_scenarios(result: AttackTreeResult, ax: Axes | None = None) -> Axes:
    """Horizontal bars of the cost of every attack scenario, cheapest highlighted.

    Parameters
    ----------
    result : AttackTreeResult
        From :func:`~cybersecuritykit.risk.systems.attack_tree.cheapest_attack`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    possible = [s for s in result.scenarios if s.possible]
    labels = [" + ".join(sorted(s.leaves)) for s in possible]
    colors = [_HIGHLIGHT if s.leaves == result.attack else _OBSERVED for s in possible]
    ax.barh(range(len(possible)), [s.cost for s in possible], color=colors)
    ax.set_yticks(range(len(possible)), labels)
    ax.invert_yaxis()
    ax.set_xlabel("attack cost")
    ax.set_title(f"cheapest attack: {result.cost:g}")
    return ax


def plot_vulnerability_window(window: VulnerabilityWindow, ax: Axes | None = None) -> Axes:
    """Unpatched hosts and daily intrusions over a vulnerability's life cycle.

    Parameters
    ----------
    window : VulnerabilityWindow
        From :func:`~cybersecuritykit.risk.systems.vulnerability_window.vulnerability_window`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ax.plot(window.days, window.unpatched, color=_REFERENCE, label="unpatched hosts")
    ax.bar(window.days, window.intrusions, color=_OBSERVED, label="intrusions")
    ax.axvline(window.peak_day, color=_HIGHLIGHT, linestyle="--", label="peak")
    ax.set_xlabel("day")
    ax.set_ylabel("hosts")
    ax.legend()
    return ax


def plot_gordon_loeb(
    v: float,
    loss: float,
    alpha: float,
    beta: float = 1.0,
    breach_class: str = "I",
    ax: Axes | None = None,
) -> Axes:
    """Expected net benefit of security investment, with the optimum and the 1/e bound.

    Parameters
    ----------
    v, loss, alpha, beta, breach_class
        As for :func:`~cybersecuritykit.risk.systems.gordon_loeb.gordon_loeb`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    best = gordon_loeb(v, loss, alpha, beta, breach_class)
    top = 2 * max(best.bound, best.investment)
    zs = [top * i / 200 for i in range(201)]
    net = [(v - breach_probability(z, v, alpha, beta, breach_class)) * loss - z for z in zs]
    ax.plot(zs, net, color=_OBSERVED)
    ax.axvline(best.investment, color=_HIGHLIGHT, linestyle="--", label="optimal z*")
    ax.axvline(best.bound, color=_REFERENCE, linestyle=":", label="vL/e")
    ax.set_xlabel("investment z")
    ax.set_ylabel("expected net benefit")
    ax.legend()
    return ax


def plot_claims_distribution(result: InsuranceResult, ax: Axes | None = None) -> Axes:
    """Bars of the number-of-claims distribution of an insurance pool.

    Parameters
    ----------
    result : InsuranceResult
        From :func:`~cybersecuritykit.risk.systems.insurance.cyber_insurance`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ax.bar(range(len(result.claims)), result.claims, color=_OBSERVED)
    ax.set_xlabel("claims")
    ax.set_ylabel("probability")
    verdict = "exists" if result.market_exists else "fails"
    ax.set_title(f"market {verdict}")
    return ax


def plot_loss_exceedance(result: FAIRResult, ax: Axes | None = None) -> Axes:
    """The loss exceedance curve of a FAIR simulation, with its percentiles.

    Parameters
    ----------
    result : FAIRResult
        From :func:`~cybersecuritykit.risk.systems.fair.fair_simulation`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    losses = sorted(result.annual_losses)
    n = len(losses)
    ax.step(losses, [(n - i - 1) / n for i in range(n)], where="post", color=_OBSERVED)
    for q, value in result.percentiles.items():
        ax.axvline(value, color=_REFERENCE, linestyle=":", label=f"P{q}")
    ax.set_xlabel("annual loss")
    ax.set_ylabel("probability of exceeding")
    ax.legend()
    return ax


def plot_stackelberg_coverage(result: StackelbergResult, ax: Axes | None = None) -> Axes:
    """Bars of the equilibrium coverage of each target, the attacked one highlighted.

    Parameters
    ----------
    result : StackelbergResult
        From :func:`~cybersecuritykit.risk.systems.stackelberg.stackelberg_security`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    names = list(result.coverage)
    colors = [_HIGHLIGHT if name == result.attacked else _OBSERVED for name in names]
    ax.bar(names, [result.coverage[name] for name in names], color=colors)
    ax.set_ylim(0, 1)
    ax.set_ylabel("coverage probability")
    ax.set_title(f"attacked: {result.attacked}")
    return ax


def plot_kill_chain(result: KillChainResult, ax: Axes | None = None) -> Axes:
    """Bars of the intrusion attempts stopped at each kill-chain phase.

    Parameters
    ----------
    result : KillChainResult
        From :func:`~cybersecuritykit.risk.systems.kill_chain.kill_chain`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    phases = list(result.stopped)
    ax.barh(phases, [result.stopped[p] for p in phases], color=_OBSERVED)
    ax.invert_yaxis()
    ax.set_xlabel("attempts stopped")
    ax.set_title(f"successful intrusions: {result.successes}")
    return ax


def plot_breach_sizes(sizes: Sequence[float], fit: BreachFit, ax: Axes | None = None) -> Axes:
    """Log-log complementary CDF of breach sizes with the fitted lognormal and power law.

    Parameters
    ----------
    sizes : sequence of float
        The breach sizes that were fitted.
    fit : BreachFit
        From :func:`~cybersecuritykit.risk.systems.breach_sizes.breach_size_fit`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    tail = sorted(x for x in sizes if x >= fit.xmin)
    n = len(tail)
    ax.loglog(tail, [(n - i) / n for i in range(n)], ".", color=_REFERENCE, label="data")
    root2 = math.sqrt(2) * fit.lognormal_sigma
    base = math.erfc((math.log(fit.xmin) - fit.lognormal_mu) / root2)
    lognormal = [math.erfc((math.log(x) - fit.lognormal_mu) / root2) / base for x in tail]
    power = [(x / fit.xmin) ** (1 - fit.power_law_alpha) for x in tail]
    ax.loglog(tail, lognormal, color=_OBSERVED, label="lognormal")
    ax.loglog(tail, power, color=_HIGHLIGHT, linestyle="--", label="power law")
    ax.set_xlabel("records lost")
    ax.set_ylabel("P(size >= x)")
    ax.legend()
    return ax


def plot_coverage_efficiency(result: EPSSResult, ax: Axes | None = None) -> Axes:
    """Coverage against efficiency for EPSS and for patching by CVSS score.

    Parameters
    ----------
    result : EPSSResult
        From :func:`~cybersecuritykit.risk.systems.epss.epss`.
    ax : matplotlib.axes.Axes, optional
        Axes to draw on; a new figure is created if omitted.

    Returns
    -------
    matplotlib.axes.Axes
    """
    ax = _axes(ax)
    ax.scatter([result.coverage], [result.efficiency], color=_HIGHLIGHT, label="EPSS")
    ax.scatter(
        [result.cvss_coverage], [result.cvss_efficiency], color=_REFERENCE, label="CVSS >= 7"
    )
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.set_xlabel("coverage")
    ax.set_ylabel("efficiency")
    ax.legend()
    return ax
