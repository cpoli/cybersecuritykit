r"""
Ishai, Sahai and Wagner's probing model (2003)
==============================================

Masking needed a proof. Yuval Ishai, Amit Sahai and David Wagner modelled the
attacker as reading any :math:`t` wires of a circuit, and gave an AND gadget
on :math:`t + 1` shares in which every set of :math:`t` probes is independent
of the secret. A naive gadget that recombines shares fails at the first probe.

Check every probe set of small gadgets exhaustively.
"""

# %%
import itertools

import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.sidechannel.visualizers import plot_probing_grid

# %%
# The ISW gadget computes AND on shares
# -------------------------------------

x = csk.sidechannel.boolean_shares(1, 3, seed=1)
y = csk.sidechannel.boolean_shares(1, 3, seed=2)
z = csk.sidechannel.isw_and(x, y, seed=3)
assert sum(z) % 2 == 1

# %%
# Exhaustive probing
# ------------------
# Each check enumerates every probe set and every randomness value.

results = [
    csk.sidechannel.probing_check(g, s, p)
    for g, s, p in itertools.product(("isw", "naive"), (2, 3), (1, 2))
]
for r in results:
    print(f"{r.gadget:5} shares={r.shares} probes={r.probes}: secure={r.secure}")
assert all(r.secure == (r.gadget == "isw" and r.probes < r.shares) for r in results)

fig, ax = plt.subplots(figsize=(6, 3.5))
plot_probing_grid(results, ax=ax)
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Print the leaking probe set of the ISW gadget with two shares and two
# probes. Which secret does that pair of wires reveal, and why can no
# two-share gadget avoid it?
#
# A worked solution is in :doc:`/exercises/sidechannel`.
