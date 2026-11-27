r"""
Probabilistic packet marking (Savage et al., SIGCOMM 2000)
==========================================================

A flood with forged sources still crosses the same routers. Savage,
Wetherall, Karlin and Anderson had each router, with small probability
:math:`p`, write an *edge* (its identity, the next router's, and a distance)
into the packet. The victim sorts the edges by distance and chains them into
the path. A mark from :math:`k` hops away survives with probability
:math:`p(1-p)^k`, so the farthest router is the rarest coupon, and the victim
needs fewer than :math:`\ln d / (p(1-p)^{d-1})` packets on average.

Rebuild a path, compare the marks with their expected counts, and check the
bound over many seeds. The paper's :math:`\ln d` form is an estimate; with
the harmonic number :math:`H_d` in its place it is a true upper bound.
"""

# %%
import math

import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.network import visualizers

network = csk.network

# %%
# One reconstruction
# ------------------

result = network.packet_marking(path_length=10, p=0.04, seed=1)
assert result.complete and len(result.path) == 10
print(f"{result.packets} packets to rebuild", " -> ".join(result.path[:3]), "...")

# %%
# The bound, averaged
# -------------------

bound = network.marking_bound(10, 0.04)
runs = [network.packet_marking(path_length=10, p=0.04, seed=s).packets for s in range(200)]
mean = sum(runs) / len(runs)
harmonic = sum(1 / k for k in range(1, 11)) / (0.04 * 0.96**9)
assert abs(bound - math.log(10) / (0.04 * 0.96**9)) < 1e-10
assert mean < harmonic
print(f"mean {mean:.0f}, paper's bound {bound:.0f}, H_d bound {harmonic:.0f}")

fig, axes = plt.subplots(1, 2, figsize=(11, 3.8))
long_run = network.packet_marking(
    path_length=10, p=0.04, max_packets=5000, stop_when_complete=False
)
visualizers.plot_marks(long_run, ax=axes[0])
axes[1].hist(runs, bins=20, color="#93c5fd")
axes[1].axvline(bound, color="#dc2626", label="ln d bound")
axes[1].axvline(harmonic, color="#16a34a", label="H_d bound")
axes[1].set(xlabel="packets to rebuild the path", ylabel="runs")
axes[1].legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# For a 25-hop path, find the :math:`p` that minimizes
# :func:`~cybersecuritykit.network.systems.marking.marking_bound`, and compare it with
# :math:`1/d`.
#
# A worked solution is in :doc:`/exercises/network`.
