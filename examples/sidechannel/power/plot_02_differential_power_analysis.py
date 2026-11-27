r"""
Kocher, Jaffe and Jun's differential power analysis (1999)
==========================================================

Simple power analysis needs operations that look different. Differential
power analysis needs only a statistic. For every guess :math:`k` of a key
byte, split the traces by one bit of :math:`S(p \oplus k)`, the first AES
S-box output. The difference of the two mean traces is flat noise for wrong
guesses, and shows a peak where the device handles that value for the right
one.

Recover a whole AES-128 key from 600 simulated traces.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.sidechannel.visualizers import plot_key_scores

# %%
# The traces
# ----------
# Each sample is the Hamming weight of an intermediate value plus noise.

key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")  # the FIPS-197 example key
traces = csk.sidechannel.aes_power_traces(key, 600, noise=1.0, seed=1)

# %%
# The attack
# ----------
# One difference of means per key-byte guess, 256 guesses per byte.

guesses = [csk.sidechannel.dpa_attack(traces, byte) for byte in range(16)]
recovered = bytes(g.key_byte for g in guesses)
print(f"recovered {recovered.hex()}")
assert recovered == key

fig, ax = plt.subplots(figsize=(8, 3.5))
plot_key_scores(guesses[0], ax=ax, correct=key[0], title="DPA peak for key byte 0")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Use ``bit=3`` instead of bit 0. Which bytes now fail at 600 traces, and
# which wrong guesses win? Compare them with the correct byte in binary.
#
# A worked solution is in :doc:`/exercises/sidechannel`.
