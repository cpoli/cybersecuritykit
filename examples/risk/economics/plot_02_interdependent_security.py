r"""
Interdependent security (Kunreuther and Heal, 2003)
===================================================

Howard Kunreuther and Geoffrey Heal studied risks that spread between agents,
such as a bomb in luggage transferred from one airline to another. Protecting
yourself does not protect you from your neighbour's failure, so the value of
investing depends on whether the others invest. For some costs both "everyone
invests" and "nobody invests" are equilibria, and the agents can be stuck in
the worse one.

Two toy firms each face a direct loss with probability 0.1 and catch the
other's breach with probability 0.3.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

# %%
# Three regimes
# -------------
# Investing is an equilibrium when the cost is at most :math:`pL = 100`, not
# investing when it is at least :math:`p(1 - q)L = 70`.

p, q, loss = 0.1, 0.3, 1_000
cheap = csk.risk.interdependent_security(p, q, loss, cost=60)
middle = csk.risk.interdependent_security(p, q, loss, cost=80)
dear = csk.risk.interdependent_security(p, q, loss, cost=120)
print(cheap.equilibria, middle.equilibria, dear.equilibria)
assert cheap.equilibria == ("II",)
assert middle.equilibria == ("II", "NN")  # Two equilibria: coordination matters.
assert dear.equilibria == ("NN",)

# %%
# Stuck in the bad equilibrium
# ----------------------------
# At cost 120 nobody invests, although both investing is cheaper for both.

assert dear.social_optimum == "II"
assert sum(dear.costs["II"]) < sum(dear.costs["NN"])

costs = list(range(40, 141, 5))
results = [csk.risk.interdependent_security(p, q, loss, c) for c in costs]
fig, ax = plt.subplots(figsize=(6, 3.5))
for label, profile, y in (("everyone invests", "II", 1), ("nobody invests", "NN", 0)):
    xs = [c for c, r in zip(costs, results, strict=True) if profile in r.equilibria]
    ax.scatter(xs, [y] * len(xs), label=label)
ax.axvspan(70, 100, color="#dddddd", label="both are equilibria")
ax.set_yticks([0, 1], ["NN", "II"])
ax.set_xlabel("cost of protection")
ax.legend(loc="center right")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Raise the contagion probability ``q`` to 0.6. Where does the band of two
# equilibria start now, and why does stronger contagion widen it?
#
# A worked solution is in :doc:`/exercises/risk`.
