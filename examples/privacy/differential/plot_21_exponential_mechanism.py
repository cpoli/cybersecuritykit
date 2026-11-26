r"""
The exponential mechanism (McSherry and Talwar, 2007)
=====================================================

Adding noise works for numbers, but many questions have answers that are
not numbers: the most common diagnosis, the best price, the winning model.
Frank McSherry and Kunal Talwar scored each candidate :math:`r` with a
utility :math:`u(D, r)` whose sensitivity is :math:`\Delta u`, and chose
:math:`r` with probability

.. math::

   \Pr[r] \;\propto\; \exp\!\Bigl(\frac{\varepsilon\, u(D, r)}{2 \Delta u}\Bigr).

The factor 2 covers the normalizing constant, which also moves when one
person changes. The result is :math:`\varepsilon`-differentially private, and
with high probability it picks a candidate whose utility is close to the
best.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.privacy.visualizers import plot_exponential_choice

privacy = csk.privacy

# %%
# The most common diagnosis
# -------------------------
# A synthetic clinic of 500 patients. The utility of a diagnosis is how many
# patients have it, so one patient changes it by at most 1.

people = privacy.synthetic_population(500, seed=2007)
counts = [sum(p.condition == c for p in people) for c in privacy.CONDITIONS]
print(dict(zip(privacy.CONDITIONS, counts, strict=True)))
best = privacy.CONDITIONS[counts.index(max(counts))]
assert best == "diabetes"

# %%
# Trading accuracy for privacy
# ----------------------------
# A small :math:`\varepsilon` spreads the choice almost evenly; a large one
# concentrates it on the leaders. Diabetes (92) and flu (91) are nearly
# tied, so even at :math:`\varepsilon = 2` flu keeps a real chance: the
# mechanism never promises the exact winner, only a near-winner.

choices = {}
for epsilon in (0.1, 0.5, 2.0):
    choice = privacy.exponential_mechanism(
        privacy.CONDITIONS, counts, 1.0, epsilon, seed=2007, samples=2000
    )
    top = max(choice.candidates, key=choice.choices.count)
    share = choice.choices.count(best) / len(choice.choices)
    print(f"epsilon = {epsilon}: chose {best} {share:.0%} of the time")
    assert top == best
    choices[epsilon] = choice
assert choices[0.1].choices.count(best) < choices[2.0].choices.count(best)

fig, (left, right) = plt.subplots(1, 2, figsize=(11, 4), sharey=True)
plot_exponential_choice(choices[0.1], ax=left)
left.set_title(r"$\varepsilon = 0.1$")
plot_exponential_choice(choices[2.0], ax=right)
right.set_title(r"$\varepsilon = 2$")
for ax in (left, right):
    ax.tick_params(axis="x", labelrotation=30)
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Compute by hand the probability of choosing asthma (count 78) at
# :math:`\varepsilon = 0.5`, and check it against ``choice.probabilities``.
#
# A worked solution is in :doc:`/exercises/privacy`.
