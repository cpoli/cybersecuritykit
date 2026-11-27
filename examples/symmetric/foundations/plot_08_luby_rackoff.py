r"""
Pseudorandom permutations from Feistel rounds (Luby and Rackoff, 1988)
======================================================================

Michael Luby and Charles Rackoff proved what Feistel's construction buys: with
independent pseudorandom round functions, three rounds give a pseudorandom
permutation. Two rounds do not. Feed in :math:`(L, R)` and :math:`(L', R)`
with the same right half; after two rounds the left outputs satisfy

.. math::

   Y_L \oplus Y'_L = L \oplus L',

which a random permutation does only with probability :math:`2^{-n}`. Measure
the distinguisher's advantage for one to four rounds.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.symmetric.visualizers import plot_distinguisher_advantage

sym = csk.symmetric

# %%
# The two-round distinguisher
# ---------------------------
# Each trial queries either the Feistel cipher or a random permutation on 16-bit
# blocks and checks the relation. The advantage is the difference between the
# two acceptance rates.

results = [sym.luby_rackoff_distinguisher(r, 8, trials=300, seed=7) for r in (1, 2, 3, 4)]
for r in results:
    print(f"{r.rounds} rounds: Feistel {r.feistel_accepts}, random {r.random_accepts}")
assert results[0].advantage > 0.95 and results[1].advantage > 0.95
assert abs(results[2].advantage) < 0.05 and abs(results[3].advantage) < 0.05

# %%
# Plot
# ----
# The advantage falls from 1 to 0 at the third round, as Luby and Rackoff's
# theorem predicts for this attack.

ax = plot_distinguisher_advantage(results)
ax.set_title("Two-round distinguisher against r-round Feistel")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Three rounds resist chosen plaintexts but not chosen ciphertexts. Find a
# distinguisher for three rounds that also queries the inverse permutation.
#
# A worked solution is in :doc:`/exercises/symmetric`.
