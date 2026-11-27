r"""
Stackelberg security games and ARMOR (Pita et al., 2008)
========================================================

In 2007 Los Angeles International Airport began scheduling its checkpoints
and canine patrols with ARMOR, built by Milind Tambe's group. The defender
commits to a randomized coverage of the targets; the attacker watches long
enough to learn the coverage probabilities and then attacks his best target.
The strong Stackelberg equilibrium does better than any predictable schedule
and better than spreading the guards evenly.

One toy patrol guards three targets of unequal value.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.risk import visualizers

# %%
# The game
# --------
# Payoffs are (defender covered, defender uncovered, attacker covered,
# attacker uncovered).

T = csk.risk.TargetPayoffs
targets = [
    T("terminal 1", 5, -10, -5, 10),
    T("terminal 2", 3, -6, -3, 6),
    T("cargo", 1, -2, -1, 2),
]
result = csk.risk.stackelberg_security(targets, resources=1)
print({k: round(c, 3) for k, c in result.coverage.items()}, result.attacked)
assert abs(sum(result.coverage.values()) - 1) < 1e-9
assert result.coverage["terminal 1"] > result.coverage["terminal 2"] > result.coverage["cargo"]

# %%
# Commitment beats uniform coverage
# ---------------------------------
# Spreading one patrol evenly leaves terminal 1 two-thirds uncovered; the
# equilibrium coverage more than halves the defender's expected loss.

print(round(result.defender_utility, 3), round(result.uniform_defender_utility, 3))
assert abs(result.uniform_defender_utility - (-5.0)) < 1e-9
assert result.defender_utility > 0.5 * result.uniform_defender_utility

ax = visualizers.plot_stackelberg_coverage(result)
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Give the airport a second patrol (``resources=2``). Which target is attacked
# now, and how much does the defender's expected payoff improve?
#
# A worked solution is in :doc:`/exercises/risk`.
