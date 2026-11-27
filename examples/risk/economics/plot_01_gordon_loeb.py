r"""
The Gordon-Loeb investment model (2002)
=======================================

Lawrence Gordon and Martin Loeb asked how much a firm should spend to protect
an information set facing a loss :math:`L` with breach probability :math:`v`.
For two broad classes of breach probability functions the optimal investment
never exceeds :math:`vL/e`, about 37% of the expected loss, and it does not
always rise with the vulnerability.

Find the optimum for a toy information set worth one million.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.risk import visualizers

# %%
# The optimal investment and the 1/e bound
# ----------------------------------------

best = csk.risk.gordon_loeb(v=0.5, loss=1_000_000, alpha=1e-5)
print(round(best.investment), round(best.breach_probability, 4), round(best.bound))
assert best.investment < best.bound  # z* < vL / e.
assert abs(best.bound - 0.5 * 1_000_000 / 2.718281828459045) < 1e-6
assert best.net_benefit > 0

# %%
# More vulnerable is not always worth more
# ----------------------------------------
# Under the class I function a nearly hopeless information set (v near 1) gets
# less than a moderate one; under class II a nearly safe one gets nothing.

vs = [0.1 * k for k in range(1, 10)]
spend = {
    cls: [csk.risk.gordon_loeb(v, 1_000_000, 1e-5, 1.0, cls).investment for v in vs]
    for cls in csk.risk.BREACH_CLASSES
}
assert spend["I"][0] == 0.0 and spend["II"][-1] == 0.0
assert max(spend["II"]) > spend["II"][-1]  # Investment rises with v, then falls.

fig, axes = plt.subplots(1, 2, figsize=(11, 3.5))
visualizers.plot_gordon_loeb(0.5, 1_000_000, 1e-5, ax=axes[0])
for cls, values in spend.items():
    axes[1].plot(vs, values, marker="o", label=f"class {cls}")
axes[1].set_xlabel("vulnerability v")
axes[1].set_ylabel("optimal investment")
axes[1].legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Double the productivity ``alpha`` of security spending. Does the optimal
# investment double, halve, or do something else? Is it still below vL/e?
#
# A worked solution is in :doc:`/exercises/risk`.
