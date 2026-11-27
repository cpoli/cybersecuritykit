r"""
Code Red follows a logistic curve (Moore, Shannon and Brown, 2002)
==================================================================

On 19 July 2001 Code Red version 2 infected more than 359,000 hosts in under
14 hours through a buffer overflow in Microsoft IIS. David Moore, Colleen
Shannon and Jeffery Brown measured it from a network telescope, a large block
of unused addresses that sees a fixed share of all random scans. A worm that
scans :math:`s` random addresses per step, from a space of :math:`\Omega`
addresses holding :math:`N` vulnerable hosts, follows the SI logistic

.. math::

   \frac{da}{dt} = K a (1 - a), \qquad K = \frac{s N}{\Omega},
   \qquad a(t) = \frac{1}{1 + e^{-K (t - T)}}.

Staniford, Paxson and Weaver fitted :math:`K \approx 1.8` per hour to Code
Red's curve. The scan here probes integers in a toy address space.
"""

# %%
import math

import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.malware.visualizers import plot_logistic_fit

malware = csk.malware

# %%
# A random-scanning worm
# ----------------------
# 2000 vulnerable hosts in :math:`2^{20}` addresses, 500 scans per step, so
# :math:`K = 0.95`.

run = malware.scanning_worm(2000, 2**20, 500, steps=40, seed=1)
fractions = [i / 2000 for i in run.infected]
K = malware.logistic_rate(500, 2000, 2**20)
assert run.infected[-1] == 2000

# %%
# Fitting the curve
# -----------------
# A straight line through :math:`\log(a / (1 - a))` gives the rate. The worm
# runs in whole steps, so each step multiplies the infected count by about
# :math:`1 + K`, and the fitted continuous rate is close to :math:`\ln(1 + K)`.

times = list(range(len(fractions)))
fit = malware.fit_logistic(times, fractions)
print(f"K = {K:.3f}, ln(1 + K) = {math.log(1 + K):.3f}, fitted {fit.rate:.3f}")
assert abs(fit.rate - math.log(1 + K)) < 0.1

ax = plot_logistic_fit(times, fractions, fit)
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Double the address space to :math:`2^{21}`. Predict the new rate and the
# fitted midpoint before running the simulation, then check.
#
# A worked solution is in :doc:`/exercises/malware`.
