r"""
k-anonymity by generalization and suppression (Sweeney and Samarati, 2002)
==========================================================================

Removing names does not anonymize a table: ZIP code, sex and birth date
single out almost everyone. Latanya Sweeney and Pierangela Samarati asked
for a guarantee instead. Call those columns the *quasi-identifier*. A
release is :math:`k`-anonymous if every combination of quasi-identifier
values it contains is shared by at least :math:`k` records,

.. math::

   \min_{c \,\in\, \text{classes}} |c| \;\ge\; k,

so a linkage attack lands on a crowd of at least :math:`k` people. The table
gets there by *generalizing* each column up a hierarchy (``13053`` to
``1305*`` to ``130**``, an exact age to a 5-, 10- or 20-year band, then
``*``) and by *suppressing* a few outlying records. Samarati's search walks
the lattice of generalization levels from the bottom and keeps the first
node that works, so nothing is generalized more than it must be.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.privacy.visualizers import plot_equivalence_classes

privacy = csk.privacy

# %%
# The private table
# -----------------
# A synthetic clinic of 200 invented patients. With ZIP code, sex and full
# birth date, every one of them is unique.

people = privacy.synthetic_population(200, seed=2002)
before = privacy.uniqueness(people)
print(f"{before.unique} of {before.total} patients are unique on {before.quasi}")
assert before.fraction == 1.0
raw = privacy.generalize(people, (0, 0, 0))
print(f"releasing ZIP, exact age and sex: k = {privacy.k_anonymity(raw)}")
assert privacy.k_anonymity(raw) == 1

# %%
# Minimal generalization
# ----------------------
# For each :math:`k`, the search returns the lowest node of the
# ``(zip, age, sex)`` lattice that is :math:`k`-anonymous. For
# :math:`k = 2` the release keeps exact ZIP codes and 10-year age bands but
# drops sex; from :math:`k = 5` on, it has to drop the ages altogether.

for k in (2, 5, 10):
    table = privacy.k_anonymize(people, k)
    classes = privacy.equivalence_classes(table)
    print(f"k = {k:2d}: levels {table.levels}, {len(classes)} classes")
    assert privacy.k_anonymity(table) >= k
    assert all(len(c.conditions) >= k for c in classes)

# %%
# Suppression buys detail
# -----------------------
# A few patients born in rare years force the whole table up a level.
# Allowing the release to drop up to 20 of the 200 records lets the search
# stop lower in the lattice for :math:`k = 2`, with 5-year age bands.

strict = privacy.k_anonymize(people, 2)
loose = privacy.k_anonymize(people, 2, max_suppressed=20)
print(f"no suppression: levels {strict.levels}")
print(f"up to 20 dropped: levels {loose.levels}, {loose.suppressed} dropped")
assert sum(loose.levels) < sum(strict.levels)
assert 0 < loose.suppressed <= 20
assert privacy.k_anonymity(loose) >= 2

table = privacy.k_anonymize(people, 10)
ax = plot_equivalence_classes(privacy.equivalence_classes(table))
ax.set_title(f"A 10-anonymous release, levels {table.levels}")
ax.figure.set_size_inches(9, 4)
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Count, for :math:`k = 2`, how many records the release must suppress to
# keep exact ZIP codes and 5-year age bands, levels ``(0, 1, 0)``. Hint:
# generalize to those levels and add up the classes smaller than 2.
#
# A worked solution is in :doc:`/exercises/privacy`.
