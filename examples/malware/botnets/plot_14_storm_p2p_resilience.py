r"""
A peer-to-peer botnet under takedown (Storm, 2007)
==================================================

The Storm worm botnet of 2007 had no central server to seize. Its bots found
commands through Overnet, a Kademlia-style peer-to-peer overlay, so a takedown
meant removing peers. Albert, Jeong and Barabási had shown in 2000 that a
scale-free network keeps a giant component when nodes fail at random but
falls apart when its hubs are removed first. That asymmetry told defenders to
go after the best-connected peers. In a graph with degree distribution
:math:`p_k`, random removal breaks the giant component only past

.. math::

   f_c = 1 - \frac{1}{\langle k^2 \rangle / \langle k \rangle - 1},

which tends to 1 for scale-free graphs. The overlay here is a
:class:`~cybersecuritykit.malware.core.base.ContactGraph`. Kademlia routing itself is
taught in blockchainkit's
`network history <https://cpoli.github.io/blockchainkit/history/network_breakthroughs.html#kademlia-routing-by-xor-distance>`__.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.malware.visualizers import plot_resilience

malware = csk.malware

# %%
# Random against targeted removal
# -------------------------------
# A 2000-peer scale-free overlay. Removing a random 20% of peers leaves most
# of it connected; removing the top 20% by degree shatters it.

overlay = malware.barabasi_albert_graph(2000, 2, seed=3)
fractions = [0.0, 0.02, 0.05, 0.1, 0.2, 0.3]
random_ = malware.botnet_resilience(overlay, fractions, seed=3)
targeted = malware.botnet_resilience(overlay, fractions, strategy="targeted")
print("random:  ", random_.largest)
print("targeted:", targeted.largest)
assert random_.largest[4] > 0.7 and targeted.largest[4] < 0.05

ax = plot_resilience([random_, targeted])
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Later P2P botnets capped each peer's number of links. Build an Erdős-Rényi
# overlay with the same mean degree and repeat the targeted takedown. How much
# harder does it become?
#
# A worked solution is in :doc:`/exercises/malware`.
