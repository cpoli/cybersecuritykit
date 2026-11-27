r"""
bcrypt's adaptive cost (Provos and Mazieres, 1999)
==================================================

A password hash that is cheap today is cheap squared tomorrow. Niels Provos
and David Mazieres designed bcrypt around an "expensive key schedule" whose
work doubles with every step of a cost parameter stored in the hash itself:

.. math::

   \text{work}(c) \propto 2^{c}.

As hardware speeds up, a server raises :math:`c` for new hashes without
changing the scheme. Measure the toy's work at each cost, then follow the
cost a server would choose to keep pace with Moore's law.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.auth.visualizers import plot_slow_hash_work

auth = csk.auth

# %%
# Work doubles with the cost
# --------------------------
# Each step of the cost doubles the rounds of the key schedule: the toy takes
# :math:`2^{c+1} + 2` hashes, two per round plus one at each end.

hashes = [auth.eks_hash("kabo42", b"16-byte-salt-xyz", cost) for cost in range(9)]
for h in hashes:
    print(f"cost {h.cost}: {h.work} hashes")
assert all(b.work - 2 == 2 * (a.work - 2) for a, b in zip(hashes, hashes[1:], strict=False))
assert len({h.digest for h in hashes}) == len(hashes)

ax = plot_slow_hash_work(hashes)
ax.set_title("EksBlowfish-style work against the cost")
ax.figure.tight_layout()

plt.show()

# %%
# Keeping pace with hardware
# --------------------------
# The paper's default cost was 6 in 1999. If attacker speed doubles every two
# years, adding one to the cost every two years keeps the time per guess fixed.

for year in (1999, 2009, 2019, 2029):
    print(year, auth.adaptive_cost(year))
assert auth.adaptive_cost(2019) == auth.adaptive_cost(1999) + 10

# %%
# Exercise
# --------
# A server verifies one login in 100 ms at cost 12. What cost keeps that time
# if its hardware becomes eight times faster, and how much does each guess cost
# an attacker on the same hardware before and after?
#
# A worked solution is in :doc:`/exercises/auth`.
