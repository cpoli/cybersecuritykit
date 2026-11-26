r"""
t-closeness and the similarity attack (Li, Li and Venkatasubramanian, 2007)
===========================================================================

l-diversity counts distinct sensitive values, but an attacker learns from
their *distribution*. A class whose diagnoses are all heart conditions
reveals a heart condition even though no single value is certain: this is
the *similarity attack*. Ninghui Li, Tiancheng Li and Suresh
Venkatasubramanian asked instead that each class look like the whole table.
A release is :math:`t`-close if, for every class :math:`c`, the distance
between its distribution :math:`P_c` and the table's :math:`Q` is at most
:math:`t`. For an ordered attribute they used the Earth Mover's Distance,

.. math::

   D[P, Q] = \frac{1}{m - 1} \sum_{i=1}^{m}
   \Bigl| \sum_{j=1}^{i} (p_j - q_j) \Bigr|,

which charges more for moving mass far along the order. Without an order the
distance is the total variation :math:`\tfrac12 \sum_i |p_i - q_i|`.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.privacy.visualizers import plot_equivalence_classes

privacy = csk.privacy

# %%
# Diverse but not close
# ---------------------
# A synthetic clinic of 120 patients. The diagnoses are ordered so that
# related ones sit next to each other: heart disease beside hypertension.
# The minimal 4-anonymous, 3-diverse release has classes whose diagnosis mix
# is far from the clinic's.

people = privacy.synthetic_population(120, seed=2007)
order = privacy.CONDITIONS
table = privacy.k_anonymize(people, 4, l=3, order=order)
print(f"levels {table.levels}: k = {privacy.k_anonymity(table)}, l = {privacy.l_diversity(table)}")
print(f"ordered t = {privacy.t_closeness(table, order):.3f}")
print(f"unordered t = {privacy.t_closeness(table):.3f}")
assert privacy.k_anonymity(table) >= 4
assert privacy.l_diversity(table) >= 3
assert privacy.t_closeness(table, order) > 0.2

# %%
# Tightening t
# ------------
# Each smaller :math:`t` pushes the search up the lattice: first sex goes,
# then the ages widen. The classes get fewer and larger, and each comes to
# mirror the clinic as a whole. That is the price: at :math:`t = 0` the
# release would say nothing a population average does not.

releases = {}
for t in (0.2, 0.15, 0.05):
    release = privacy.k_anonymize(people, 4, l=3, t=t, order=order)
    classes = privacy.equivalence_classes(release)
    distance = privacy.t_closeness(release, order)
    print(f"t <= {t:.2f}: levels {release.levels}, {len(classes)} classes, t = {distance:.3f}")
    assert distance <= t
    releases[t] = classes
sizes = [len(classes) for classes in releases.values()]
assert sizes == sorted(sizes, reverse=True)

fig, (left, right) = plt.subplots(1, 2, figsize=(10, 4), sharey=False)
plot_equivalence_classes(privacy.equivalence_classes(table), ax=left)
left.set_title("4-anonymous and 3-diverse")
plot_equivalence_classes(releases[0.05], ax=right)
right.set_title("also 0.05-close")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Repeat the search with the unordered distance (``order=None``) and
# :math:`t = 0.2`. Which levels does it return, and why does the unordered
# distance demand more generalization than the ordered one?
#
# A worked solution is in :doc:`/exercises/privacy`.
