r"""
Linear cryptanalysis (Matsui, 1993)
===================================

Mitsuru Matsui broke DES with known plaintext alone by approximating it with
a linear equation. An S-box satisfies :math:`a \cdot x = b \cdot S(x)` for a
fraction :math:`1/2 + \varepsilon` of inputs, and the piling-up lemma
combines :math:`k` approximations into one with bias

.. math::

   \varepsilon = 2^{k-1} \prod_{i=1}^{k} \varepsilon_i .

Across three rounds of Heys's SPN four approximations of bias :math:`1/4`
give :math:`\varepsilon = 1/32`. Guess the last round key bits, partially
decrypt, and keep the guess whose equation is most biased; about
:math:`1/\varepsilon^2 \approx 1000` texts are needed, and 10000 suffice.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.symmetric.visualizers import plot_key_scores, plot_sbox_table

sym = csk.symmetric

# %%
# The linear approximation table
# ------------------------------
# Heys's Table 4, as counts minus 8: entry :math:`(a, b)` is
# :math:`16\,\varepsilon`.

lat = sym.linear_approximation_table(sym.HEYS_SBOX)
assert lat[0xB][0x4] == 4 and lat[0x4][0x5] == -4
bias = 2**3 * (4 / 16) * (-4 / 16) * (-4 / 16) * (-4 / 16)
print(f"piling-up bias {bias}")
assert abs(abs(bias) - 1 / 32) < 1e-12

# %%
# Key recovery
# ------------
# The observed bias of the right guess is close to :math:`1/32`.

keys = sym.spn_round_keys(4, seed=2026)
result = sym.linear_attack(keys, known_plaintexts=10000)
true = keys[-1] & 0x0F0F
print(f"recovered {result.partial_key:04x}, true {true:04x}, bias {max(result.scores):.4f}")
assert result.partial_key == true
assert abs(max(result.scores) - 1 / 32) < 0.015

fig, (left, right) = plt.subplots(1, 2, figsize=(10, 4))
plot_sbox_table(lat, "Linear approximation table", ax=left)
plot_key_scores(result, true_key=true, ax=right)
right.set_title("Bias per subkey guess")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Rerun the attack with 200, 500 and 2000 known plaintexts and find roughly
# where it starts to succeed. Compare with :math:`1/\varepsilon^2`.
#
# A worked solution is in :doc:`/exercises/symmetric`.
