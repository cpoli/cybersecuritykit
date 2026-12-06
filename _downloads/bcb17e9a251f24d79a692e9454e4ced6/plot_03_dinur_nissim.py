r"""
Dinur-Nissim reconstruction from noisy answers (Dinur and Nissim, 2003)
=======================================================================

A curator holds a secret bit per person, :math:`d \in \{0, 1\}^n`, and answers
subset-sum queries with bounded noise,
:math:`a_q = \sum_{i \in q} d_i + e_q` with :math:`|e_q| \le E`. Irit Dinur
and Kobbi Nissim proved that if every subset may be queried, any candidate
:math:`c` consistent with all the answers is close to the truth:

.. math::

   \Big|\sum_{i \in q} c_i - a_q\Big| \le E \ \ \forall q
   \quad\Longrightarrow\quad
   |\{i : c_i \ne d_i\}| \le 4E.

Noise of order :math:`o(n)` therefore protects almost nobody. This
*Fundamental Law of Information Recovery* is the reason differential privacy
adds noise that grows with the number of queries.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.privacy.visualizers import plot_reconstruction

privacy = csk.privacy

# %%
# Exact answers
# -------------
# Twelve people, each with a secret bit. Without noise, the :math:`2^{12}`
# answers pin the database down exactly.

secret = (1, 0, 1, 1, 0, 0, 1, 0, 1, 1, 1, 0)
exact = privacy.reconstruction_attack(secret, 0, seed=2003)
print(f"noise 0: {exact.errors} wrong bits, candidate {exact.candidate}")
assert exact.candidate == secret

# %%
# Noise is not enough
# -------------------
# The curator now adds uniform noise in :math:`[-E, E]`. The attacker keeps
# any candidate that fits every answer within :math:`E`; the error stays
# inside the :math:`4E` bound for every :math:`E`, and in practice the best
# candidate is far closer than the bound, even when :math:`E = 8` is two thirds
# of the database size.

results = [privacy.reconstruction_attack(secret, e, seed=2003) for e in (0, 1, 2, 4, 8)]
for r in results:
    print(f"noise {r.noise}: {r.errors} wrong bits (bound {r.bound}) over {r.queries} queries")
    assert r.errors <= r.bound
assert results[-1].errors < len(secret) / 2

ax = plot_reconstruction(results)
ax.set_title("Reconstructing a 12-bit database from noisy subset sums")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Repeat the attack with ``count=200`` random queries instead of all
# :math:`2^{12}`. How large can :math:`E` be before the candidate is no
# better than a coin flip per person?
#
# A worked solution is in :doc:`/exercises/privacy`.
