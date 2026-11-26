r"""
Annualized loss expectancy (FIPS 65, 1979)
==========================================

FIPS PUB 65, the US National Bureau of Standards' guideline for risk analysis
in data processing installations, priced each threat as a loss per incident
times the number of incidents per year. A safeguard is worth buying when it
lowers that annual figure by more than it costs.

Price three threats to a toy computer room, then a safeguard against data
entry errors.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

# %%
# The threats
# -----------
# Fire is rare but expensive; typing errors are cheap but happen every day.

Threat = csk.risk.Threat
threats = [
    Threat("fire", asset_value=500_000, exposure_factor=0.5, annual_rate=0.01),
    Threat("data entry error", asset_value=20_000, exposure_factor=0.05, annual_rate=250),
    Threat("laptop theft", asset_value=8_000, exposure_factor=1.0, annual_rate=2),
]
ale = csk.risk.annual_loss_expectancy(threats)
print(dict(ale.annual_loss), ale.total)
assert ale.single_loss["fire"] == 250_000 and ale.annual_loss["fire"] == 2_500
assert max(ale.annual_loss, key=ale.annual_loss.__getitem__) == "data entry error"
assert ale.total == 268_500

# %%
# Is the safeguard worth it?
# --------------------------
# Input validation costs 9,000 a year and cuts data entry errors from 250 to
# 50 a year.

after = [threats[0], Threat("data entry error", 20_000, 0.05, 50), threats[2]]
value = csk.risk.safeguard_value(threats, after, annual_cost=9_000)
print(value.net_benefit, round(value.return_on_investment, 2))
assert value.worthwhile and value.net_benefit == 191_000

fig, ax = plt.subplots(figsize=(6, 3.5))
ax.bar(list(ale.annual_loss), list(ale.annual_loss.values()), color="#4c72b0")
ax.set_ylabel("annual loss expectancy")
ax.set_title(f"total ALE {ale.total:,.0f}")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# A sprinkler system costing 3,000 a year halves the exposure factor of fire.
# Is it worthwhile? What fire rate would make it break even?
#
# A worked solution is in :doc:`/exercises/risk`.
