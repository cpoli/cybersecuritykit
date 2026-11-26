r"""
No threshold on scale-free networks (Pastor-Satorras and Vespignani, 2001)
==========================================================================

Kephart and White's threshold assumed every host has about the same number of
contacts. Romualdo Pastor-Satorras and Alessandro Vespignani showed that on a
network with a heavy-tailed degree distribution the threshold becomes

.. math::

   \lambda_c = \frac{\langle k \rangle}{\langle k^2 \rangle},

and :math:`\langle k^2 \rangle` grows without bound with network size. The
hubs keep re-infecting each other, so a virus can persist at any infection
rate. This explained why old viruses survived for years at low prevalence.
The scale-free model itself is taught in blockchainkit's
`network history <https://cpoli.github.io/blockchainkit/history/network_breakthroughs.html#scale-free-networks>`__.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.malware.visualizers import plot_degree_distribution, plot_epidemic_curves

malware = csk.malware

# %%
# Two graphs with the same mean degree
# ------------------------------------
# A Barabási-Albert graph and a random graph both have mean degree 8. The
# hubs of the first halve its threshold.

ba = malware.barabasi_albert_graph(2000, 4, seed=1)
er = malware.erdos_renyi_graph(2000, 8, seed=1)
print("thresholds:", malware.epidemic_threshold(ba), malware.epidemic_threshold(er))
assert malware.epidemic_threshold(ba) < 0.6 * malware.epidemic_threshold(er)
assert max(ba.degrees) > 5 * max(er.degrees)

# %%
# One infection rate, two outcomes
# --------------------------------
# With :math:`\beta / \delta = 0.09` the virus dies out on the random graph
# but stays endemic on the scale-free one.

curves = {}
for name, graph in (("scale-free", ba), ("random", er)):
    run = malware.sis_on_graph(graph, 0.018, 0.2, steps=300, initial=50, seed=2)
    curves[name] = run.fractions
assert curves["random"][-1] == 0.0
assert sum(curves["scale-free"][-50:]) / 50 > 0.05

fig, (left, right) = plt.subplots(1, 2, figsize=(10, 4))
plot_degree_distribution(ba, ax=left)
plot_epidemic_curves(curves, title="beta = 0.018, delta = 0.2", ax=right)
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Build Barabási-Albert graphs of 500, 2000 and 8000 nodes with ``m = 4`` and
# compute ``epidemic_threshold`` for each. How does the threshold change with
# size, and what does that predict for the whole Internet?
#
# A worked solution is in :doc:`/exercises/malware`.
