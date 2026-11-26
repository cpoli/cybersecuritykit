r"""
Argon2 and memory hardness (Biryukov, Dinu and Khovratovich, 2015)
==================================================================

A slow hash is still cheap on custom hardware that runs thousands of copies
in parallel. Argon2, the winner of the 2015 Password Hashing Competition, also
makes the attacker pay in memory: it fills :math:`m` blocks, each depending on
the previous block and an earlier one,

.. math::

   B_i = H\big(B_{i-1} \,\|\, B_{\phi(i)}\big), \qquad \phi(i) < i - 1,

so an attacker who keeps only every :math:`k`-th block must recompute the
missing ones whenever they are needed. Measure that recomputation penalty on
a toy one-lane, data-independent Argon2i.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.auth.visualizers import plot_memory_tradeoff

auth = csk.auth

# %%
# Filling the memory
# ------------------
# The honest computation stores all blocks and hashes each one once.

result = auth.memory_hard_hash("kabo42", b"16-byte-salt-xyz", 256)
honest = auth.tradeoff_attack(result, stored_every=1)
print(f"{result.memory_blocks} blocks, {honest.hashes} hashes")
assert honest.penalty == 1.0

# %%
# Trading memory for time
# -----------------------
# Storing a fraction :math:`1/k` of the blocks costs a growing number of
# recomputations: the penalty rises much faster than the memory falls.

costs = [auth.tradeoff_attack(result, stored_every=k) for k in (1, 2, 4, 8, 16)]
for c in costs:
    print(f"memory {c.memory_fraction:.3f}: penalty {c.penalty:.1f}x")
penalties = [c.penalty for c in costs]
assert penalties == sorted(penalties)
assert costs[-1].penalty > 4

ax = plot_memory_tradeoff(costs)
ax.set_title("Recomputation penalty of storing fewer blocks")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# The time-area product of an attack is its memory times its time. Compute it
# for each point above, relative to the honest computation, and decide whether
# saving memory ever pays off for this toy.
#
# A worked solution is in :doc:`/exercises/auth`.
