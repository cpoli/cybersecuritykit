r"""
Partial guessing metrics (Bonneau, 2012)
========================================

Joseph Bonneau analysed 70 million anonymized Yahoo! passwords and argued
that Shannon entropy is the wrong measure: an attacker guesses the most
popular passwords first and stops when enough accounts fall. His
:math:`\alpha`-guesswork measures the expected work to break a fraction
:math:`\alpha` of accounts, converted to bits,

.. math::

   \tilde G_\alpha = \log_2\!\left(\frac{2\,G_\alpha}{\lambda_{\mu_\alpha}} - 1\right)
   + \log_2 \frac{1}{2 - \lambda_{\mu_\alpha}},

so that a uniform distribution over :math:`2^k` passwords scores :math:`k`
bits for every :math:`\alpha`. Plot the curve for a uniform distribution and
for a skewed synthetic corpus.
"""

# %%
from collections import Counter

import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.auth.visualizers import plot_guesswork_curve

auth = csk.auth

# %%
# Uniform passwords are flat
# --------------------------
# For 1,024 equally likely passwords every metric is exactly 10 bits.

uniform = [1] * 1024
for alpha in (0.1, 0.5, 0.9):
    bits = auth.guesswork_bits(uniform, alpha)
    print(f"uniform, alpha = {alpha}: {bits:.3f} bits")
    assert abs(bits - 10) < 1e-10
assert abs(auth.shannon_entropy(uniform) - 10) < 1e-10

# %%
# Real choices are skewed
# -----------------------
# A synthetic corpus has much higher Shannon entropy than its weakest
# accounts deserve: breaking the first tenth costs only a few bits of work.

counts = list(Counter(auth.synthetic_corpus(5000, seed=2012)).values())
shannon = auth.shannon_entropy(counts)
low, high = auth.guesswork_bits(counts, 0.1), auth.guesswork_bits(counts, 0.9)
print(f"Shannon {shannon:.2f} bits, G_0.1 = {low:.2f}, G_0.9 = {high:.2f} bits")
assert low < high and low < shannon - 3

ax = plot_guesswork_curve(counts)
ax.set_title(r"$\alpha$-guesswork of a synthetic corpus")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Compute :math:`\tilde\lambda_\beta` for :math:`\beta = 1, 10, 100` on the same
# corpus, and explain why an online attacker limited to ten guesses per account
# cares about :math:`\tilde\lambda_{10}` rather than :math:`H`.
#
# A worked solution is in :doc:`/exercises/auth`.
