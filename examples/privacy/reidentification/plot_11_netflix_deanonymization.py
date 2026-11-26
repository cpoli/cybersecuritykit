r"""
De-anonymizing the Netflix Prize data (Narayanan and Shmatikov, 2008)
=====================================================================

In 2006 Netflix released 100 million movie ratings with subscriber names
replaced by numbers. Arvind Narayanan and Vitaly Shmatikov showed that the
release was not anonymous: a few ratings known approximately, with their
dates, single out one record. Their *Scoreboard-RH* scores every record
:math:`r` against the auxiliary information,

.. math::

   S(\mathrm{aux}, r) = \sum_{i \in \mathrm{aux}} \frac{\mathrm{sim}(\mathrm{aux}_i, r_i)}
   {\log(1 + |\mathrm{supp}(i)|)},

so rare movies count most, and declares a match only when the best score
stands :math:`\phi` standard deviations above the second best. Sparse
high-dimensional data have no crowd to hide in.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.privacy.visualizers import plot_sparse_scores

privacy = csk.privacy

# %%
# A synthetic ratings release
# ---------------------------
# 500 subscribers rate 20 of 1,000 films each; popularity follows a Zipf law,
# so a few films are rated by many and most by a handful.

data = privacy.synthetic_ratings(500, 1000, seed=2008)
support = privacy.item_support(data)
print(f"most rated film: {max(support)} raters; median film: {sorted(support)[500]}")
assert max(support) > 10 * sorted(support)[500]

# %%
# Eight noisy ratings
# -------------------
# The attacker knows eight of subscriber 42's ratings, each off by up to one
# star and two weeks, as from a public review site.

aux = privacy.auxiliary_information(data, 42, 8, seed=1)
match = privacy.sparse_deanonymize(data, aux)
print(f"best record {match.match}, eccentricity {match.eccentricity:.1f}")
assert match.match == 42
assert match.eccentricity > match.phi

# %%
# How much auxiliary information is enough
# ----------------------------------------
# Repeat the attack on 40 subscribers with two to eight known ratings. With
# a few ratings almost every target is found, and the eccentricity test
# keeps wrong matches rare.

for count in (2, 4, 6, 8):
    found = wrong = 0
    for user in range(40):
        m = privacy.sparse_deanonymize(
            data, privacy.auxiliary_information(data, user, count, seed=user)
        )
        found += m.match == user
        wrong += m.match is not None and m.match != user
    print(f"{count} ratings: {found} of 40 found, {wrong} wrong")
    assert wrong <= 2
assert found >= 36

ax = plot_sparse_scores(match)
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Give the attacker only popular films: build an auxiliary list from the
# target's ratings of the 50 most rated films. How many ratings does the
# attack now need to reach the eccentricity threshold?
#
# A worked solution is in :doc:`/exercises/privacy`.
