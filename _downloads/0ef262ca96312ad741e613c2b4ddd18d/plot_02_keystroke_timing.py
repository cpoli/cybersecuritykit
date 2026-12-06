r"""
Song, Wagner and Tian's keystroke timing attack on SSH (2001)
=============================================================

SSH encrypts every keystroke, but in interactive mode sends each one in its
own packet as soon as it is typed. Dawn Song, David Wagner and Xuqing Tian
showed that the gaps between packets reveal the gaps between keys, and those
depend on the keys: two keys on alternate hands follow each other quickly,
two on the same finger slowly. A hidden Markov model over key pairs ranks
candidate passwords.

Rank a dictionary by the likelihood of simulated inter-keystroke times.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.sidechannel.visualizers import plot_keystroke_ranking

# %%
# The latencies
# -------------
# The attacker sees only the time between packets.

words = ["dragon", "monkey", "shadow", "master", "qwerty", "sunset", "freedom", "summer"]
latencies = csk.sidechannel.keystroke_latencies("dragon", seed=2)
print("latencies (ms):", [round(t) for t in latencies])

# %%
# The ranking
# -----------

result = csk.sidechannel.keystroke_attack(latencies, words)
print(f"top three: {result.candidates[:3]}")
assert result.rank("dragon") == 0

fig, ax = plt.subplots(figsize=(6, 3.5))
plot_keystroke_ranking(result, ax=ax, highlight="dragon")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Type each word with ten different seeds. How often does the typed word
# rank first, and which words are confused with each other?
#
# A worked solution is in :doc:`/exercises/sidechannel`.
