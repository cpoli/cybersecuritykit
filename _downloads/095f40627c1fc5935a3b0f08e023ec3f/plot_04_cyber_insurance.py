r"""
Cyber-insurance and correlated risk (Böhme, 2005)
=================================================

Rainer Böhme argued that a monoculture of software makes cyber risks
correlated: one exploit hits many insured firms in the same year. The number
of claims is then beta-binomial with a fat right tail, the insurer must charge
for the bad years, and once the premium exceeds what risk-averse firms will
pay for cover, the market does not exist.

Insure 200 toy firms, each losing 1 with probability 0.05 a year.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.risk import visualizers

# %%
# Independent risks are insurable
# -------------------------------
# Premiums cover the claims in all but 1% of years.

independent = csk.risk.cyber_insurance(200, 0.05, 0.0, loss=1.0, risk_aversion=2.0)
print(independent.premium, round(independent.willingness_to_pay, 4))
assert independent.market_exists

# %%
# Correlation destroys the market
# -------------------------------
# The expected number of claims does not change, but the bad years get worse.

correlated = csk.risk.cyber_insurance(200, 0.05, 0.1, loss=1.0, risk_aversion=2.0)
print(correlated.premium)
assert not correlated.market_exists
assert correlated.premium > 3 * independent.premium
mean = sum(k * c for k, c in enumerate(correlated.claims))
assert abs(mean - 200 * 0.05) < 1e-6

fig, axes = plt.subplots(1, 2, figsize=(11, 3.5), sharex=True)
visualizers.plot_claims_distribution(independent, ax=axes[0])
visualizers.plot_claims_distribution(correlated, ax=axes[1])
axes[0].set_xlim(0, 80)
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Find, to two decimal places, the largest correlation at which the market for
# these 200 firms still exists. What happens to it if the firms become more
# risk-averse (``risk_aversion=4``)?
#
# A worked solution is in :doc:`/exercises/risk`.
