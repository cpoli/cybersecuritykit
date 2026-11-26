r"""
Rainbow tables (Oechslin, 2003)
===============================

Hellman's 1980 time-memory trade-off stores only the two ends of long chains
that alternate hashing with a reduction back into the password space.
Philippe Oechslin used a different reduction :math:`R_i` in every column,

.. math::

   p_0 \xrightarrow{H} h_0 \xrightarrow{R_0} p_1 \xrightarrow{H} h_1
   \xrightarrow{R_1} \cdots \xrightarrow{R_{t-1}} p_t,

so two colliding chains merge only when they collide in the same column, and
one table replaces Hellman's many. A lookup tries each column from the end,
costing about :math:`t^2/2` hashes for chains of length :math:`t`. Build toy
tables over four-letter passwords and watch longer chains trade memory for
lookup time.
"""

# %%
import random

import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.auth.visualizers import plot_lookup_cost

auth = csk.auth

# %%
# A table over a tiny space
# -------------------------
# Four lowercase letters from a six-letter alphabet give 1,296 passwords. A
# table of 150 chains of length 20 stores 150 pairs yet covers most of them.

alphabet = "abcdef"
table = auth.rainbow_table(4, chains=150, chain_length=20, alphabet=alphabet, seed=2003)
coverage = auth.rainbow_coverage(table)
print(f"space {table.space}, {table.chains} chains, coverage {coverage:.1%}")
found = auth.rainbow_lookup(table, auth.hash_password("face"))
print(found)
assert coverage > 0.6 and found.password == "face"

# %%
# Memory against lookup time
# --------------------------
# Keep the number of chains times their length fixed: fewer, longer chains
# store less but cost more hashes per lookup.

rng = random.Random(1)
targets = ["".join(rng.choices(alphabet, k=4)) for _ in range(40)]
digests = [auth.hash_password(p) for p in targets]
runs = []
for t in (5, 10, 20, 40):
    t_table = auth.rainbow_table(4, chains=3000 // t, chain_length=t, alphabet=alphabet, seed=t)
    lookups = [auth.rainbow_lookup(t_table, d) for d in digests]
    hits = sum(r.password is not None for r in lookups)
    cost = sum(r.hashes for r in lookups) / len(lookups)
    print(f"t = {t:2d}: {t_table.chains:3d} chains, {hits}/40 found, {cost:.0f} hashes")
    assert all(r.password in (None, p) for r, p in zip(lookups, targets, strict=True))
    runs.append((t_table, lookups))
costs = [sum(r.hashes for r in lookups) for _, lookups in runs]
assert costs == sorted(costs)

# %%
# Salt defeats the table
# ----------------------
# The table inverts the bare hash only; a salted hash of the same password is
# a different digest that no chain reaches.

assert auth.rainbow_lookup(table, auth.hash_password("face", b"salt")).password is None

ax = plot_lookup_cost(runs)
ax.set_title("Rainbow-table chains: memory against lookup cost")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Show that a lookup in a rainbow table with chains of length :math:`t` needs at
# most :math:`t(t+1)/2` hashes before checking false alarms, and compare it with
# Hellman's :math:`t` tables of :math:`t` steps each.
#
# A worked solution is in :doc:`/exercises/auth`.
