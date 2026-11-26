r"""
FAIR quantitative risk (Jones, 2006)
====================================

Jack Jones's Factor Analysis of Information Risk replaces single-point
guesses with ranges. Loss event frequency is threat event frequency times
vulnerability, each a calibrated (minimum, most likely, maximum) estimate, and
a Monte Carlo simulation turns them into a distribution of annual loss. The
answer is a loss exceedance curve: the chance that a year's losses exceed any
given amount.

Simulate a toy phishing scenario for 10,000 years.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.risk import visualizers

# %%
# Ranges in, a distribution out
# -----------------------------
# Between 1 and 12 phishing campaigns a year, each succeeding 5-40% of the
# time, each costing 10,000 to 1,000,000.

result = csk.risk.fair_simulation(
    threat_event_frequency=(1, 4, 12),
    vulnerability=(0.05, 0.2, 0.4),
    loss_magnitude=(10_000, 50_000, 1_000_000),
    years=10_000,
    seed=2026,
)
print(round(result.mean), {k: round(v) for k, v in result.percentiles.items()})
assert result.percentiles[50] < result.mean < result.percentiles[90]  # A long right tail.

# %%
# The loss exceedance curve
# -------------------------
# The mean hides the bad years: in about one year in sixty losses top a million.

tail = result.exceedance(1_000_000)
print(tail)
assert 0.005 < tail < 0.05

ax = visualizers.plot_loss_exceedance(result)
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Security awareness training cuts the most likely vulnerability from 0.2 to
# 0.1 (and the maximum from 0.4 to 0.2). How much do the mean annual loss and
# the chance of a million-loss year fall?
#
# A worked solution is in :doc:`/exercises/risk`.
