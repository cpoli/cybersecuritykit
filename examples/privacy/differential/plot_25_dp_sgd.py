r"""
DP-SGD and the moments accountant (Abadi et al., 2016)
======================================================

Membership inference shows that trained models leak their training sets.
Martín Abadi, Andy Chu, Ian Goodfellow, Brendan McMahan, Ilya Mironov,
Kunal Talwar and Li Zhang trained with differential privacy built into
stochastic gradient descent. Each step samples a batch with probability
:math:`q` per example, clips every example's gradient to norm :math:`C`,
and adds Gaussian noise before averaging,

.. math::

   \tilde g = \frac{1}{|B|}\Bigl(\sum_{i \in B} \frac{g_i}{\max(1, \|g_i\| / C)}
   + \mathcal N(0, \sigma^2 C^2 I)\Bigr).

Their *moments accountant* tracks the log moments of the privacy loss of
the subsampled Gaussian, the same quantity as Rényi DP, and gives far
tighter totals than composition theorems over thousands of steps.
"""

# %%
import math

import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.privacy.visualizers import plot_training_loss

privacy = csk.privacy

# %%
# The paper's figure
# ------------------
# Sampling rate :math:`q = 0.01`, :math:`\sigma = 4`, 10 000 steps and
# :math:`\delta = 10^{-5}`. Abadi et al. report :math:`\varepsilon \approx
# 1.26` from the moments accountant, against 9.34 from the strong
# composition theorem.

account = privacy.moments_accountant(0.01, 4.0, 10000, 1e-5)
print(f"moments accountant: epsilon = {account.epsilon:.2f} at order {account.alpha}")
assert abs(account.epsilon - 1.26) < 0.01

# %%
# Private logistic regression
# ---------------------------
# Two synthetic, well-separated clusters of 600 points. With 200 steps at
# :math:`q = 0.05`, noise barely costs accuracy, while :math:`\sigma = 4`
# brings :math:`\varepsilon` below 1.

data = privacy.synthetic_classification(600, seed=2016)
runs = {}
for sigma in (0.0, 1.0, 4.0):
    result = privacy.dp_sgd(data, steps=200, sample_rate=0.05, sigma=sigma, seed=2016)
    print(f"sigma = {sigma}: accuracy {result.accuracy:.3f}, epsilon = {result.epsilon:.2f}")
    runs[f"$\\sigma = {sigma:g}$, $\\varepsilon = {result.epsilon:.2f}$"] = result
results = list(runs.values())
assert math.isinf(results[0].epsilon)
assert results[1].epsilon > results[2].epsilon
assert results[2].epsilon < 1
assert all(r.accuracy > 0.95 for r in results)

ax = plot_training_loss(runs)
ax.set_title("DP-SGD on 600 synthetic points")

plt.show()

# %%
# Exercise
# --------
# Keep :math:`q = 0.01` and :math:`\sigma = 4`. How many steps can the
# training run before the moments accountant passes :math:`\varepsilon = 2`?
#
# A worked solution is in :doc:`/exercises/privacy`.
