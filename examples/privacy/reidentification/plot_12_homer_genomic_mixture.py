r"""
Detecting a person in a pooled DNA mixture (Homer et al., 2008)
===============================================================

Genome-wide association studies used to publish the allele frequencies of
their case pools, on the grounds that an average over hundreds of people
reveals nobody. Nils Homer and colleagues showed otherwise. Given someone's
genotype :math:`Y_j` at thousands of SNPs and the frequencies of a reference
population :math:`Pop_j`, the published pool frequencies :math:`M_j` are
slightly pulled towards each member, and the pull adds up:

.. math::

   D_j = |Y_j - Pop_j| - |Y_j - M_j|,
   \qquad
   T = \frac{\bar D}{s_D / \sqrt{n}}.

Outsiders give :math:`T` near zero; members give large :math:`T`. Within
weeks the NIH withdrew public access to pooled GWAS data.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.privacy.visualizers import plot_homer_statistics

privacy = csk.privacy

# %%
# A synthetic study
# -----------------
# 10,000 independent SNPs with uniform allele frequencies. A pool of 50
# participants is published as its mean allele fractions; a separate
# reference sample of 500 people stands in for the population.

frequencies = privacy.population_frequencies(10000, seed=2008)
pool = privacy.sample_genotypes(frequencies, 50, seed=1)
outsiders = privacy.sample_genotypes(frequencies, 50, seed=2)
reference = privacy.pool_frequencies(privacy.sample_genotypes(frequencies, 500, seed=3))
mixture = privacy.pool_frequencies(pool)

# %%
# Testing members and outsiders
# -----------------------------
# Homer's statistic for every participant and every outsider. With the
# threshold :math:`T > 3`, members are found and outsiders are cleared.

members = [privacy.homer_test(g, mixture, reference).t_statistic for g in pool]
others = [privacy.homer_test(g, mixture, reference).t_statistic for g in outsiders]
found = sum(t > 3 for t in members)
false = sum(t > 3 for t in others)
print(f"members detected: {found} of {len(pool)}; outsiders accused: {false} of {len(outsiders)}")
print(
    f"mean T: members {sum(members) / len(members):.1f}, outsiders {sum(others) / len(others):.1f}"
)
assert found >= 45
assert false <= 2

ax = plot_homer_statistics(members, others, threshold=3.0)
ax.set_title("Homer's test on a pool of 50 synthetic genomes")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Grow the pool from 50 to 400 participants with the same 10,000 SNPs. How
# many members does the test still detect, and how many SNPs would restore
# the power you saw with 50?
#
# A worked solution is in :doc:`/exercises/privacy`.
