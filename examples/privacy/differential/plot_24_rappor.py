r"""
RAPPOR: local differential privacy at scale (Erlingsson, Pihur and Korolova, 2014)
==================================================================================

The mechanisms so far trust a curator with the raw data. Úlfar Erlingsson,
Vasyl Pihur and Aleksandra Korolova built RAPPOR so that each browser
randomizes its own report, Warner-style, before sending it. A client hashes
its value (here a home page) into a Bloom filter :math:`B`, then

1. keeps a *permanent* randomized copy :math:`B'`: each bit becomes 1 or 0
   with probability :math:`f/2` each, and stays as it is otherwise;
2. sends an *instantaneous* report :math:`S`: bit :math:`i` is 1 with
   probability :math:`q` if :math:`B'_i = 1` and :math:`p` otherwise.

The permanent step bounds what the server learns over any number of reports,

.. math::

   \varepsilon_\infty = 2h \ln\!\Bigl(\frac{1 - f/2}{f/2}\Bigr),

for :math:`h` hash functions. The server inverts the noise on the bit
counts and regresses them on the candidates' Bloom filters.
"""

# %%
import math
import random

import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.privacy.visualizers import plot_rappor_estimates

privacy = csk.privacy

# %%
# Ten thousand clients
# --------------------
# Six invented home pages with a skewed popularity.

candidates = [f"home{i}.test" for i in range(6)]
truth = dict(zip(candidates, (4000, 2500, 1500, 1000, 600, 400), strict=True))
values = [c for c, n in truth.items() for _ in range(n)]
random.Random(2014).shuffle(values)
reports = privacy.rappor_encode(values, bits=64, hashes=2, seed=2014)
estimate = privacy.rappor_decode(reports, candidates)
print(f"epsilon_infinity = {reports.epsilon:.2f}")
for c, e in zip(candidates, estimate.estimates, strict=True):
    print(f"{c}: true {truth[c]:5d}, estimated {e:7.0f}")
assert abs(reports.epsilon - 4 * math.log(3)) < 1e-10
assert all(abs(e - truth[c]) < 600 for c, e in zip(candidates, estimate.estimates, strict=True))
ranking = sorted(candidates, key=dict(zip(candidates, estimate.estimates, strict=True)).get)
assert ranking[-1] == "home0.test"

# %%
# Less noise, less privacy
# ------------------------
# Lowering :math:`f` from 0.5 to 0.25 tightens every estimate but almost
# doubles :math:`\varepsilon_\infty`.

sharp = privacy.rappor_decode(
    privacy.rappor_encode(values, bits=64, hashes=2, f=0.25, seed=2014), candidates
)
error = sum(abs(e - truth[c]) for c, e in zip(candidates, estimate.estimates, strict=True))
sharp_error = sum(abs(e - truth[c]) for c, e in zip(candidates, sharp.estimates, strict=True))
sharp_epsilon = privacy.rappor_encode(values[:1], bits=64, hashes=2, f=0.25).epsilon
print(f"f = 0.5: total error {error:.0f}; f = 0.25: total error {sharp_error:.0f}")
print(f"f = 0.25: epsilon_infinity = {sharp_epsilon:.2f}")
assert sharp_error < error
assert sharp_epsilon > reports.epsilon

ax = plot_rappor_estimates(estimate, truth)
ax.set_title(r"RAPPOR, 10 000 clients, $f = 0.5$")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Encode the same clients with ``hashes=1``. What is
# :math:`\varepsilon_\infty`, and how does the total error change?
#
# A worked solution is in :doc:`/exercises/privacy`.
