r"""
Attack trees (Schneier, 1999)
=============================

Bruce Schneier's attack trees turn the fault tree on the attacker: the root
is the attacker's goal, OR nodes are alternatives and AND nodes are steps that
must all succeed. Putting a cost on every leaf and taking the minimum over the
alternatives gives the cheapest attack, and marking leaves impossible shows
what a defence buys.

Schneier's own example is opening a safe.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.risk import visualizers

# %%
# The safe
# --------

B, Gate = csk.risk.BasicEvent, csk.risk.Gate
open_safe = Gate(
    "or",
    (
        B("pick lock"),
        B("cut open"),
        Gate("and", (B("eavesdrop"), B("bribe"))),
        Gate("and", (B("find written combo"), B("open with combo"))),
    ),
)
costs = {
    "pick lock": 30.0,
    "cut open": 10.0,
    "eavesdrop": 20.0,
    "bribe": 60.0,
    "find written combo": 40.0,
    "open with combo": 1.0,
}
result = csk.risk.cheapest_attack(open_safe, costs)
print(sorted(result.attack), result.cost)
assert result.attack == frozenset({"cut open"}) and result.cost == 10.0

# %%
# A defence moves the attacker
# ----------------------------
# A thicker door makes cutting impossible. The attacker moves to the next
# cheapest scenario, and the cost of attack triples.

hardened = csk.risk.cheapest_attack(open_safe, costs, impossible={"cut open"})
assert hardened.attack == frozenset({"pick lock"}) and hardened.cost == 30.0
assert len(hardened.scenarios) == 4

fig, axes = plt.subplots(1, 2, figsize=(11, 3.5), sharex=True)
visualizers.plot_attack_scenarios(result, ax=axes[0])
visualizers.plot_attack_scenarios(hardened, ax=axes[1])
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# The owner can also hide the written combination, which makes "find written
# combo" impossible. Which single defence, the door or hiding the combination,
# raises the cost of the cheapest attack more, and what do both together give?
#
# A worked solution is in :doc:`/exercises/risk`.
