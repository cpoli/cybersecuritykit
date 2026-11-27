r"""
Brier, Clavier and Olivier's correlation power analysis (2004)
==============================================================

DPA splits traces on a single bit and throws the other seven away. Eric
Brier, Christophe Clavier and Francis Olivier used a leakage model instead:
the Pearson correlation between the traces and the predicted Hamming weight
:math:`\mathrm{HW}(S(p \oplus k))` for each guess :math:`k`. Using all eight
bits, it needs far fewer traces.

Compare the key rank of DPA and CPA as traces accumulate.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.sidechannel.visualizers import plot_key_rank

# %%
# Traces
# ------

key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
traces = csk.sidechannel.aes_power_traces(key, 600, noise=1.0, seed=1)
counts = [10, 20, 40, 80, 160, 320, 600]

# %%
# Rank of the right key byte
# --------------------------
# Rank 0 means the attack names the right byte.

cpa = [csk.sidechannel.cpa_attack(traces.head(n), 0).rank(key[0]) for n in counts]
dpa = [csk.sidechannel.dpa_attack(traces.head(n), 0).rank(key[0]) for n in counts]
print(f"CPA ranks {cpa}\nDPA ranks {dpa}")
assert cpa[-1] == 0 and dpa[-1] == 0
assert cpa.index(0) <= dpa.index(0)

fig, ax = plt.subplots(figsize=(7, 3.5))
plot_key_rank(counts, cpa, ax=ax, label="CPA")
plot_key_rank(counts, dpa, ax=ax, label="DPA")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Repeat the comparison for all 16 key bytes. On average how many traces does
# each attack need before every rank is 0?
#
# A worked solution is in :doc:`/exercises/sidechannel`.
