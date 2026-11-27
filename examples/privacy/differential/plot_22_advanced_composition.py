r"""
Advanced composition (Dwork, Rothblum and Vadhan, 2010)
=======================================================

Every private answer spends budget. Run :math:`k` mechanisms that are each
:math:`\varepsilon`-differentially private and the simple bound adds them
up to :math:`k\varepsilon`, so a thousand small queries look like no privacy
at all. Cynthia Dwork, Guy Rothblum and Salil Vadhan looked at the *privacy
loss* :math:`\ln \frac{p(x \mid D)}{p(x \mid D')}` as a random variable.
Its mean per step is only about :math:`\varepsilon^2 / 2`, and the sum of
:math:`k` of them concentrates, so for any :math:`\delta' > 0` the
composition is :math:`(\varepsilon', \delta')`-private with

.. math::

   \varepsilon' = \sqrt{2k \ln(1/\delta')}\,\varepsilon
   + k\varepsilon\,(e^{\varepsilon} - 1).

The budget now grows like :math:`\sqrt{k}` instead of :math:`k`.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.privacy.visualizers import plot_privacy_loss

privacy = csk.privacy

# %%
# Basic against advanced
# ----------------------
# Many queries at :math:`\varepsilon = 0.01` each, with
# :math:`\delta' = 10^{-6}`. For a handful of queries the simple sum is
# better; past a few dozen, the square root wins and the gap keeps growing.

for k in (10, 100, 1000):
    basic = privacy.basic_composition([0.01] * k)
    advanced = privacy.advanced_composition(0.01, 0.0, k, 1e-6)
    print(f"k = {k:4d}: basic {basic.epsilon:6.3f}, advanced {advanced.epsilon:6.3f}")
assert privacy.advanced_composition(0.01, 0.0, 10, 1e-6).epsilon > 0.1
assert privacy.advanced_composition(0.01, 0.0, 1000, 1e-6).epsilon < 2.0

# %%
# The privacy loss, simulated
# ---------------------------
# A hundred Laplace releases at :math:`\varepsilon = 0.1`, against the worst
# pair of neighbours. The summed loss averages about 0.48, far below the
# basic bound of 10, and almost never passes the advanced bound of 6.3.

loss = privacy.privacy_loss_samples(0.1, 100, seed=2010, samples=2000)
basic = privacy.basic_composition([0.1] * 100)
advanced = privacy.advanced_composition(0.1, 0.0, 100, 1e-6)
print(f"mean loss {loss.mean:.3f}, largest {max(loss.losses):.2f}")
print(f"basic bound {basic.epsilon:.2f}, advanced bound {advanced.epsilon:.2f}")
assert abs(loss.mean - 100 * (0.1 + 2.718281828459045**-0.1 - 1)) < 0.05
assert max(loss.losses) < advanced.epsilon < basic.epsilon

ax = plot_privacy_loss(loss, {"advanced bound": advanced.epsilon, "basic bound": basic.epsilon})
ax.set_title(r"100 Laplace releases at $\varepsilon = 0.1$")

plt.show()

# %%
# Exercise
# --------
# Find the smallest number of queries :math:`k` at :math:`\varepsilon = 0.01`
# and :math:`\delta' = 10^{-6}` for which advanced composition beats the
# basic sum.
#
# A worked solution is in :doc:`/exercises/privacy`.
