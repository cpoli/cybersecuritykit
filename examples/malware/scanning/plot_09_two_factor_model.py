r"""
The two-factor worm model (Zou, Gong and Towsley, 2002)
=======================================================

The simple logistic predicts that Code Red should have kept growing until
every host was infected. Instead, its scan rate fell and the infected count
peaked and declined. Cliff Zou, Weibo Gong and Don Towsley added two factors.
Patching and cleaning remove both infected and susceptible hosts, and network
congestion slows infection as the worm grows:

.. math::

   \frac{di}{dt} = \beta (1 - i)^{\eta}\, s\, i - \gamma i, \qquad
   \frac{dq}{dt} = \mu\, s\, (i + r).

Here :math:`s` is the susceptible fraction, :math:`r` the cleaned one and
:math:`q` the patched one. The model fit Code Red's measured curve far better
than the logistic.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.malware.visualizers import plot_epidemic_curves, plot_two_factor

malware = csk.malware

# %%
# Without the two factors, the logistic
# -------------------------------------
# With :math:`\eta = \gamma = \mu = 0` every host is infected in the end.

simple = malware.two_factor_worm(0.8, eta=0, gamma=0, mu=0, duration=60)
assert abs(simple.infected[-1] - 1) < 1e-6

# %%
# With them, a peak and a decline
# -------------------------------
# Congestion and cleaning hold the peak below 40% of hosts, and the infected
# share then falls as patching takes over.

model = malware.two_factor_worm(0.8, eta=3, gamma=0.05, mu=0.06, duration=60)
peak = max(model.infected)
print(f"peak {peak:.3f}, final {model.infected[-1]:.3f}")
assert peak < 0.45 and model.infected[-1] < peak / 3
assert model.removed[-1] + model.quarantined[-1] > 0.85

fig, (left, right) = plt.subplots(1, 2, figsize=(10, 4))
plot_epidemic_curves(
    {"logistic": simple.infected, "two-factor": model.infected}, times=simple.times, ax=left
)
plot_two_factor(model, ax=right)
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Turn off congestion (``eta=0``) but keep cleaning and patching. How much
# higher is the peak, and how much earlier does it come?
#
# A worked solution is in :doc:`/exercises/malware`.
