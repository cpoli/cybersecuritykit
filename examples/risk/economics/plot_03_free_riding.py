r"""
Weakest link, total effort and best shot (Varian, 2004)
=======================================================

Hal Varian, following Ross Anderson's argument that security failures are
often economic ones, asked how a system's security depends on its users'
efforts. If it depends on the sum of efforts (total effort) or the best one
(best shot), all but the user who values it most free ride; if it depends on
the weakest link, everyone does the same, too little.

Three toy users value security at 2, 4 and 8, and effort costs each 1 a unit.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

# %%
# Who works under each technology
# -------------------------------

values, costs = [2.0, 4.0, 8.0], [1.0, 1.0, 1.0]
results = {t: csk.risk.free_riding(values, costs, t) for t in csk.risk.TECHNOLOGIES}
for t, r in results.items():
    print(t, [round(e, 3) for e in r.nash_efforts])
total = results["total effort"]
assert total.nash_efforts[:2] == (0.0, 0.0)  # Users 1 and 2 free ride.
weakest = results["weakest link"]
assert len(set(weakest.nash_efforts)) == 1  # Everyone matches the weakest.

# %%
# Equilibrium security is too low
# -------------------------------
# In every case the Nash level falls short of the social optimum; the weakest
# link is the worst, at less than half the optimal level.

for r in results.values():
    assert r.nash_level < r.optimal_level and r.nash_welfare < r.optimal_welfare
assert weakest.nash_level < 0.5 * weakest.optimal_level

fig, ax = plt.subplots(figsize=(6, 3.5))
x = range(len(results))
ax.bar([i - 0.2 for i in x], [r.nash_level for r in results.values()], 0.4, label="Nash")
ax.bar([i + 0.2 for i in x], [r.optimal_level for r in results.values()], 0.4, label="optimum")
ax.set_xticks(list(x), list(results))
ax.set_ylabel("security level")
ax.legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Under the weakest link, add a fourth user who values security at only 1.
# What happens to the equilibrium level, and what does that say about large
# systems built from many components?
#
# A worked solution is in :doc:`/exercises/risk`.
