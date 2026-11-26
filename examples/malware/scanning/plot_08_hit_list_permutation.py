r"""
Hit lists and permutation scanning (Staniford, Paxson and Weaver, 2002)
=======================================================================

Stuart Staniford, Vern Paxson and Nicholas Weaver asked how fast a worm could
be made, so defenders would know what to prepare for. A random scanner is slow
twice over. It starts slowly, because one copy takes a long time to find a
second. It also finishes slowly, because copies keep probing addresses that
others have already probed. A *hit list* of known vulnerable addresses removes
the slow start. *Permutation scanning*, where all copies walk one shared
pseudo-random order and a copy jumps elsewhere when it lands on an infected
host, removes most of the duplicated work. Together they give a "Warhol worm"
that could cover the Internet in about fifteen minutes.

.. math::

   t_{\text{random}}(a) \approx \frac{1}{K} \ln \frac{a}{a_0}, \qquad
   a_0 = \frac{\text{hit list}}{N} \text{ instead of } \frac{1}{N}.

The scan probes integers in a toy address space.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.malware.visualizers import plot_scan_redundancy

malware = csk.malware

# %%
# Three strategies, one population
# --------------------------------
# 2000 vulnerable hosts in :math:`2^{20}` addresses, 500 probes per copy per step.

runs = [
    malware.scanning_worm(2000, 2**20, 500, steps=60, strategy="random", seed=1),
    malware.scanning_worm(2000, 2**20, 500, steps=60, strategy="hit_list", hit_list=200, seed=1),
    malware.scanning_worm(2000, 2**20, 500, steps=60, strategy="permutation", seed=1),
]
for r in runs:
    print(f"{r.strategy:>11}: 50% at step {r.steps_to(0.5)}, 99% at step {r.steps_to(0.99)}")

# %%
# A hit list removes the slow start
# ---------------------------------
# Two hundred known addresses save most of the steps the random scanner spends
# finding its first few victims.

random_, hit_list, permutation = runs
assert hit_list.steps_to(0.5) < random_.steps_to(0.5) / 2

# %%
# Permutation scanning removes the slow finish
# --------------------------------------------
# By the time each worm reaches 90%, the permutation scanner has wasted fewer
# probes than the random one, and it reaches 99% sooner.

wasted = [r.redundant[r.steps_to(0.9)] for r in (random_, permutation)]
print("redundant probes at 90%:", wasted)
assert wasted[1] < wasted[0]
assert permutation.steps_to(0.99) < random_.steps_to(0.99)

ax = plot_scan_redundancy(runs)
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Combine the two ideas by hand: how many steps would a permutation scanner
# save if it also started from a 200-address hit list? Estimate it from the
# formula above, then compare with the runs.
#
# A worked solution is in :doc:`/exercises/malware`.
