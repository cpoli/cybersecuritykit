r"""
Zipf's law in passwords (Wang et al., 2017)
===========================================

Ding Wang and colleagues fitted 14 large leaked corpora and found that the
frequency of the password of rank :math:`r` follows a Zipf law,

.. math::

   f_r = \frac{C}{r^{s}}, \qquad \log f_r = \log C - s \log r,

with exponents :math:`s` between about 0.5 and 0.9 once the long tail of
passwords used only once is dropped. The law predicts how fast online
guessing succeeds from a handful of parameters. Fit a synthetic corpus by
least squares on the log-log rank-frequency curve.
"""

# %%
from collections import Counter

import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.auth.visualizers import plot_rank_frequency

auth = csk.auth

# %%
# A Zipf-distributed corpus
# -------------------------
# The synthetic model draws base words with Zipf popularity of exponent 0.8,
# then decorates them, which bends the tail of the distribution.

counts = list(Counter(auth.synthetic_corpus(20000, exponent=0.8, seed=2017)).values())
print(f"{len(counts)} distinct passwords, most frequent seen {max(counts)} times")

# %%
# Fitting the law
# ---------------
# Dropping passwords seen fewer than five times keeps the head, where the fit
# is close to a straight line on log-log axes.

fit = auth.zipf_fit(counts, min_count=5)
print(f"s = {fit.exponent:.3f}, C = {fit.constant:.1f}, R^2 = {fit.r_squared:.3f}")
assert 0.5 < fit.exponent < 1.5 and fit.r_squared > 0.9

ax = plot_rank_frequency(counts, fit)
ax.set_title("Rank-frequency of a synthetic corpus")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Under the fitted law, what fraction of accounts does an online attacker break
# with the top 10 guesses? Compare the prediction with the corpus itself.
#
# A worked solution is in :doc:`/exercises/auth`.
