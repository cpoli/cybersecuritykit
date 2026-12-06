r"""
Slammer saturates the network (Moore et al., 2003)
==================================================

On 25 January 2003 the Slammer worm (also called Sapphire) fitted in a single
376-byte UDP packet aimed at Microsoft SQL Server. It needed no handshake, so
each copy scanned as fast as its link allowed. The infected count doubled
every 8.5 seconds, and more than 90% of the roughly 75,000 vulnerable hosts
were infected within ten minutes. Then the network itself became the limit:
with total capacity :math:`C`, each of the :math:`aN` copies can only scan at

.. math::

   r(t) = \min\left(s, \frac{C}{a(t) N}\right),

so growth turned from exponential to linear. The model here integrates that
equation and sends nothing.
"""

# %%
import math

import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.malware.visualizers import plot_epidemic_curves

malware = csk.malware

# %%
# Doubling time
# -------------
# 75,000 hosts in the IPv4 space, each scanning 4000 addresses per second,
# give :math:`K \approx 0.07` per second and a doubling time near 10 seconds.

K = malware.logistic_rate(4000, 75_000, 2**32)
doubling = math.log(2) / K
print(f"K = {K:.4f}/s, doubling every {doubling:.1f} s")
assert 8 < doubling < 11

# %%
# The bandwidth cap
# -----------------
# With total capacity for :math:`2 \times 10^7` probes a second, the two runs
# match for two minutes, until the copies saturate it. After that, growth is
# linear.

free = malware.bandwidth_limited_worm(75_000, 2**32, 4000, 1e15, duration=300)
capped = malware.bandwidth_limited_worm(75_000, 2**32, 4000, 2e7, duration=300)
at = {t: round(t / 0.1) for t in (120, 300)}
assert abs(free.infected[at[120]] - capped.infected[at[120]]) < 1e-12
assert free.infected[-1] > 0.99 and capped.infected[-1] < 0.7
assert capped.scan_rate[-1] < 4000 / 5

ax = plot_epidemic_curves(
    {"unlimited": free.infected, "capped": capped.infected},
    times=free.times,
    title="Slammer with and without a bandwidth cap",
)
ax.set_xlabel("seconds")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Double the capacity. At what time does the capped curve leave the free one
# now? Derive it from :math:`a(t) N s = C`.
#
# A worked solution is in :doc:`/exercises/malware`.
