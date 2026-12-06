r"""
Masking and second-order attacks (1999)
=======================================

Goubin and Patarin, and Chari, Jutla, Rao and Rohatgi, proposed to split
every secret into random shares, so no single sample depends on it. A
first-order masked device computes :math:`S(p \oplus k) \oplus r` and leaks
:math:`r` and :math:`S(p \oplus k) \oplus r` separately. Correlation on one
sample fails, but combining the two samples, as Messerges showed in 2000,
brings the leak back.

Attack a masked device first with CPA, then with second-order CPA.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.sidechannel.visualizers import plot_key_scores

# %%
# Masked traces
# -------------

key = bytes(range(16))
masked = csk.sidechannel.aes_power_traces(key, 2000, noise=0.3, masked=True, seed=4)

# %%
# First and second order
# ----------------------
# The second-order attack multiplies the centred samples of the mask and the
# masked value before correlating.

first = csk.sidechannel.cpa_attack(masked, 2)
second = csk.sidechannel.second_order_cpa(masked, 2)
print(f"CPA guesses {first.key_byte}, second-order CPA guesses {second.key_byte}")
assert first.key_byte != key[2] and second.key_byte == key[2]

fig, axes = plt.subplots(2, 1, figsize=(8, 5), sharex=True)
plot_key_scores(first, ax=axes[0], correct=key[2], title="First-order CPA")
plot_key_scores(second, ax=axes[1], correct=key[2], title="Second-order CPA")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Raise the noise to 1.0. How many more traces does the second-order attack
# need, compared with first-order CPA on the unmasked device?
#
# A worked solution is in :doc:`/exercises/sidechannel`.
