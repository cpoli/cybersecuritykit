r"""
Iris codes and the FAR/FRR trade-off (Daugman, 1993)
====================================================

A biometric never matches exactly, so it needs a threshold. John Daugman
encoded an iris as a bit string and compared two codes by their fractional
Hamming distance. Codes from different eyes disagree like independent coin
flips, so with :math:`N` effective degrees of freedom an impostor reaches a
distance :math:`\tau` or less with probability

.. math::

   \mathrm{FAR}(\tau) = 2^{-N} \sum_{i=0}^{\lfloor \tau N \rfloor} \binom{N}{i},

while codes from the same eye differ only by noise. Simulate both
distributions, sweep the threshold, and find the equal error rate.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.auth.visualizers import plot_far_frr, plot_score_distributions

auth = csk.auth

# %%
# Genuine and impostor distances
# ------------------------------
# With a clean capture (10% bit noise) the two distributions do not overlap;
# with a poor one (35%) they do.

clean = auth.iris_scores(400, 400, noise=0.1, seed=1993)
poor = auth.iris_scores(400, 400, noise=0.35, seed=1993)
print(f"clean: max genuine {max(clean.genuine):.3f}, min impostor {min(clean.impostor):.3f}")
assert max(clean.genuine) < min(clean.impostor)
assert max(poor.genuine) > min(poor.impostor)

# %%
# Sweeping the threshold
# ----------------------
# Raising the threshold accepts more genuine users and more impostors. The
# equal error rate is where the two error rates meet.

thresholds = [i / 100 for i in range(20, 56)]
rates = auth.far_frr(poor, thresholds)
eer = auth.equal_error_rate(poor)
print(f"poor captures: EER {eer.far:.3f} / {eer.frr:.3f} at threshold {eer.threshold:.3f}")
assert list(rates.far) == sorted(rates.far) and list(rates.frr) == sorted(rates.frr, reverse=True)
assert abs(eer.far - eer.frr) < 0.05

# %%
# The binomial tail
# -----------------
# Daugman's threshold of 0.32 gives an impostor a match probability of order
# :math:`10^{-9}` with 249 degrees of freedom, far below what 400 comparisons
# can measure.

p = auth.daugman_false_match(0.32)
print(f"FAR(0.32) = {p:.2e}")
assert 1e-10 < p < 1e-7

fig, axes = plt.subplots(1, 2, figsize=(10, 4))
plot_score_distributions(poor, eer.threshold, ax=axes[0])
plot_far_frr(rates, eer, ax=axes[1])
axes[0].set_title("Hamming distances, poor captures")
axes[1].set_title("Error rates against the threshold")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# An airport compares each traveller against a watch list of 10,000 enrolled
# irises. Using ``daugman_false_match``, choose a threshold that keeps the
# chance of any false match per traveller below one in a million.
#
# A worked solution is in :doc:`/exercises/auth`.
