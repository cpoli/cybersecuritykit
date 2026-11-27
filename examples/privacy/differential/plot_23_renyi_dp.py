r"""
Rényi differential privacy (Mironov, 2017)
==========================================

Advanced composition is a worst-case bound applied once at the end. Ilya
Mironov tracked the whole distribution of the privacy loss instead, through
the Rényi divergence of order :math:`\alpha > 1`. A mechanism is
:math:`(\alpha, \rho)`-RDP if
:math:`D_\alpha(M(D) \,\|\, M(D')) \le \rho` for all neighbours. RDP
composes by plain addition at every order, and converts back to the usual
guarantee at the end:

.. math::

   \varepsilon = k\rho(\alpha) + \frac{\ln(1/\delta)}{\alpha - 1},

minimized over :math:`\alpha`. For the Gaussian mechanism with noise
:math:`\sigma` and sensitivity 1 the curve is simply
:math:`\rho(\alpha) = \alpha / (2\sigma^2)`.
"""

# %%
import math

import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.privacy.visualizers import plot_rdp_curve

privacy = csk.privacy

# %%
# A hundred Gaussian releases
# ---------------------------
# Noise :math:`\sigma = 10`, 100 releases, :math:`\delta = 10^{-5}`. The RDP
# accountant tries each order and keeps the best.

alphas = [1.5, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64]
curve = [privacy.gaussian_rdp(a, 10.0) for a in alphas]
account = privacy.rdp_account(curve, alphas, 100, 1e-5)
print(f"RDP: epsilon = {account.epsilon:.2f} at alpha = {account.alpha}")
assert account.alpha == 6

# %%
# Against the classical route
# ---------------------------
# The classical analysis first makes each Gaussian release
# :math:`(\varepsilon_0, \delta_0)`-private with
# :math:`\varepsilon_0 = \sqrt{2 \ln(1.25/\delta_0)} / \sigma`, then composes.
# Splitting :math:`\delta` evenly, both basic and advanced composition land
# an order of magnitude above the RDP figure.

step_delta = 1e-5 / 2 / 100
eps0 = math.sqrt(2 * math.log(1.25 / step_delta)) / 10.0
basic = privacy.basic_composition([eps0] * 100)
advanced = privacy.advanced_composition(eps0, step_delta, 100, 1e-5 / 2)
print(f"basic composition: {basic.epsilon:.1f}, advanced composition: {advanced.epsilon:.1f}")
assert account.epsilon < basic.epsilon / 10
assert account.epsilon < advanced.epsilon

# %%
# Laplace too
# -----------
# The Laplace mechanism has a closed-form RDP curve as well. With scale 10
# (so :math:`\varepsilon_0 = 0.1` per release), RDP still edges out
# advanced composition.

laplace = privacy.rdp_account([privacy.laplace_rdp(a, 10.0) for a in alphas], alphas, 100, 1e-5)
classic = privacy.advanced_composition(0.1, 0.0, 100, 1e-5)
print(f"Laplace: RDP {laplace.epsilon:.2f}, advanced composition {classic.epsilon:.2f}")
assert laplace.epsilon < classic.epsilon

ax = plot_rdp_curve(account)

plt.show()

# %%
# Exercise
# --------
# How many Gaussian releases at :math:`\sigma = 10` fit in a budget of
# :math:`\varepsilon = 10` at :math:`\delta = 10^{-5}` under the RDP
# accountant?
#
# A worked solution is in :doc:`/exercises/privacy`.
