r"""
Differential cryptanalysis (Biham and Shamir, 1990)
===================================================

Eli Biham and Adi Shamir attacked DES by following how XOR differences
propagate. Keys cancel in a difference, :math:`(x \oplus k) \oplus (x' \oplus
k) = x \oplus x'`, so only the S-boxes matter, and an S-box maps input
difference :math:`\Delta x` to output difference :math:`\Delta y` with
probability

.. math::

   p(\Delta x \to \Delta y) = \frac{\#\{x : S(x) \oplus S(x \oplus \Delta x) = \Delta y\}}{16}.

Chain high-probability entries through three rounds of Heys's toy SPN, then
guess the last round key bits that peel off round four: the right guess makes
the predicted difference appear far more often than chance.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.symmetric.visualizers import plot_key_scores, plot_sbox_table

sym = csk.symmetric

# %%
# The difference distribution table
# ---------------------------------
# Heys's Table 7: input difference ``B`` gives output ``2`` for 8 of 16
# inputs. The characteristic uses that entry and two entries of 6.

ddt = sym.difference_distribution_table(sym.HEYS_SBOX)
assert ddt[0xB][0x2] == 8 and ddt[0x4][0x6] == 6 and ddt[0x2][0x5] == 6
assert all(sum(row) == 16 for row in ddt)

# %%
# Key recovery
# ------------
# 5000 chosen pairs with difference ``0B00``. The characteristic holds with
# probability :math:`27/1024`, so about 130 right pairs vote for the true key.

keys = sym.spn_round_keys(4, seed=2026)
result = sym.differential_attack(keys, pairs=5000)
true = keys[-1] & 0x0F0F
print(f"recovered {result.partial_key:04x}, true {true:04x}")
assert result.partial_key == true
print("top scores:", sorted(result.scores)[-3:])
assert max(result.scores) > sorted(result.scores)[-2] and max(result.scores) > 50

fig, (left, right) = plt.subplots(1, 2, figsize=(10, 4))
plot_sbox_table(ddt, "Difference distribution table", ax=left)
plot_key_scores(result, true_key=true, ax=right)
right.set_title("Right-pair counts per subkey guess")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Find another three-round characteristic in the table and compute its
# probability. Would it need more or fewer pairs than the one used here?
#
# A worked solution is in :doc:`/exercises/symmetric`.
