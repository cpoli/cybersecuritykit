r"""
The Laplace mechanism (Dwork, McSherry, Nissim and Smith, 2006)
===============================================================

Every attack in this gallery so far exploits answers that are exact. Cynthia
Dwork, Frank McSherry, Kobbi Nissim and Adam Smith turned the question
around and defined privacy as a property of the *algorithm*. A randomized
mechanism :math:`M` is :math:`\varepsilon`-differentially private if, for
any two databases :math:`D, D'` that differ in one person and any set of
outputs :math:`S`,

.. math::

   \Pr[M(D) \in S] \;\le\; e^{\varepsilon} \Pr[M(D') \in S].

Whatever the attacker knows, one person's presence shifts the odds of any
conclusion by at most :math:`e^{\varepsilon}`. A query :math:`f` whose value
moves by at most :math:`\Delta f` (its *sensitivity*) when one person changes
is released privately by adding Laplace noise of scale
:math:`b = \Delta f / \varepsilon`, with density
:math:`\frac{1}{2b} e^{-|x - \mu| / b}`.
"""

# %%
import math

import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.privacy.visualizers import plot_laplace_releases

privacy = csk.privacy

# %%
# Releasing a count
# -----------------
# A counting query ("how many patients have diabetes?") has sensitivity 1:
# adding or removing one patient changes it by at most one. At
# :math:`\varepsilon = 0.5` the noise scale is 2 and its standard deviation
# :math:`\sqrt{2}\, b \approx 2.83`.

release = privacy.laplace_mechanism(42.0, 1.0, 0.5, seed=2006, samples=5000)
mean = sum(release.releases) / len(release.releases)
spread = math.sqrt(sum((x - mean) ** 2 for x in release.releases) / len(release.releases))
print(f"scale b = {release.scale}, mean {mean:.2f}, standard deviation {spread:.2f}")
assert release.scale == 2.0
assert abs(mean - 42.0) < 0.2
assert abs(spread - math.sqrt(2) * release.scale) < 0.2

# %%
# The guarantee, pointwise
# ------------------------
# Neighbouring databases have counts 42 and 43. At every output :math:`x`,
# the ratio of the two Laplace densities stays within
# :math:`e^{\pm\varepsilon}`, so no output tells the attacker much about
# which database it came from.

ratios = [
    privacy.laplace_density(x / 10, 42.0, 2.0) / privacy.laplace_density(x / 10, 43.0, 2.0)
    for x in range(200, 650)
]
print(f"density ratio in [{min(ratios):.3f}, {max(ratios):.3f}]")
print(f"e^-0.5 = {math.exp(-0.5):.3f}, e^0.5 = {math.exp(0.5):.3f}")
assert all(math.exp(-0.5) - 1e-10 <= r <= math.exp(0.5) + 1e-10 for r in ratios)

ax = plot_laplace_releases(release)
ax.set_title(r"5000 releases of the count 42 at $\varepsilon = 0.5$")

plt.show()

# %%
# Exercise
# --------
# A query asks for the average age of the 200 patients, with ages clipped to
# :math:`[0, 100]`. What is its sensitivity, and what noise scale does
# :math:`\varepsilon = 0.5` need? Compare the expected absolute error with
# the count above.
#
# A worked solution is in :doc:`/exercises/privacy`.
