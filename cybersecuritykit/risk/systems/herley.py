"""The rational rejection of security advice (Herley, 2009).

C. Herley, "So long, and no thanks for the externalities: the rational
rejection of security advice by users", *New Security Paradigms Workshop*
(NSPW), 2009. Advice costs every user a little time every day, while it
protects against losses that fall on few users (and often on banks rather
than users). Valued at twice the US minimum wage, one minute a day from 180
million online adults is about 16 billion dollars a year, far more than the
direct losses most advice prevents, so ignoring it is rational.
"""

from __future__ import annotations

from cybersecuritykit import _validation
from cybersecuritykit.risk.core.base import AdviceValue

__all__ = ["security_advice_value"]

MINUTES_PER_YEAR_FACTOR = 365 / 60
"""float: Hours per year spent by a user who spends one minute a day."""


def security_advice_value(
    users: float, minutes_per_day: float, hourly_value: float, annual_loss_avoided: float
) -> AdviceValue:
    """Compare the yearly user cost of a piece of security advice with the losses it avoids.

    Parameters
    ----------
    users : float
        Number of users following the advice.
    minutes_per_day : float
        Daily time each user spends on it.
    hourly_value : float
        Value of an hour of a user's time.
    annual_loss_avoided : float
        Yearly losses the advice prevents.

    Returns
    -------
    AdviceValue
        Both totals, their ratio and the break-even daily minutes.

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> risk.security_advice_value(1_000, 1, 60, 1e6).worthwhile
    True
    """
    for value, name in (
        (users, "users"),
        (minutes_per_day, "minutes_per_day"),
        (hourly_value, "hourly_value"),
        (annual_loss_avoided, "annual_loss_avoided"),
    ):
        _validation.positive(value, name)
    per_minute = users * MINUTES_PER_YEAR_FACTOR * hourly_value
    cost = per_minute * minutes_per_day
    return AdviceValue(
        cost,
        float(annual_loss_avoided),
        cost / annual_loss_avoided,
        annual_loss_avoided / per_minute,
        annual_loss_avoided > cost,
    )
