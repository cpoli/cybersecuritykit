"""Annual loss expectancy (FIPS PUB 65, 1979).

National Bureau of Standards, *Guideline for Automatic Data Processing Risk
Analysis*, FIPS PUB 65, 1 August 1979, built on R. H. Courtney Jr.'s risk
analysis work at IBM. A threat to an asset loses a fraction of its value each
time it occurs (the single loss expectancy, SLE) and occurs at some yearly rate
(the annual rate of occurrence, ARO); the annual loss expectancy is
``ALE = SLE * ARO``, summed over threats, and a safeguard is worth buying when
it lowers the ALE by more than it costs each year. FIPS 65 rounded impacts and
frequencies to powers of ten; this version keeps exact values.
"""

from __future__ import annotations

from collections.abc import Iterable

from cybersecuritykit import _validation
from cybersecuritykit.risk.core.base import LossExpectancy, SafeguardValue, Threat
from cybersecuritykit.risk.utils.sampling import non_negative

__all__ = ["annual_loss_expectancy", "safeguard_value"]


def annual_loss_expectancy(threats: Iterable[Threat]) -> LossExpectancy:
    """Compute the single and annual loss expectancy of each threat and their total.

    Parameters
    ----------
    threats : iterable of Threat
        Threats with distinct names.

    Returns
    -------
    LossExpectancy
        Per-threat SLE and ALE, and the total ALE.

    Raises
    ------
    TypeError
        An item is not a :class:`~cybersecuritykit.risk.core.base.Threat` or a field is not
        a number.
    ValueError
        A value or rate is negative, an exposure factor is outside [0, 1], or a
        name repeats.

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> risk.annual_loss_expectancy([risk.Threat("fire", 100_000, 0.25, 0.2)]).total
    5000.0
    """
    single: dict[str, float] = {}
    annual: dict[str, float] = {}
    for threat in threats:
        if not isinstance(threat, Threat):
            raise TypeError("threats must be Threat instances")
        if threat.name in single:
            raise ValueError(f"threat {threat.name!r} is listed twice")
        value = non_negative(threat.asset_value, "asset_value")
        _validation.probability(threat.exposure_factor, "exposure_factor")
        rate = non_negative(threat.annual_rate, "annual_rate")
        single[threat.name] = value * threat.exposure_factor
        annual[threat.name] = single[threat.name] * rate
    return LossExpectancy(single, annual, sum(annual.values()))


def safeguard_value(
    before: Iterable[Threat], after: Iterable[Threat], annual_cost: float
) -> SafeguardValue:
    """Compare the annual loss expectancy with and without a safeguard against its cost.

    Parameters
    ----------
    before, after : iterable of Threat
        The threats without and with the safeguard in place.
    annual_cost : float
        The safeguard's positive yearly cost.

    Returns
    -------
    SafeguardValue
        Both ALEs, the net benefit and the return on investment.

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> before = [risk.Threat("fire", 100_000, 0.25, 0.2)]
    >>> after = [risk.Threat("fire", 100_000, 0.25, 0.05)]
    >>> risk.safeguard_value(before, after, 2_000).net_benefit
    1750.0
    """
    _validation.positive(annual_cost, "annual_cost")
    ale_before = annual_loss_expectancy(before).total
    ale_after = annual_loss_expectancy(after).total
    net = ale_before - ale_after - annual_cost
    return SafeguardValue(
        ale_before, ale_after, float(annual_cost), net, net / annual_cost, net > 0
    )
