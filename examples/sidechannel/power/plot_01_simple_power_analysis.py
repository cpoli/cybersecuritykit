r"""
Kocher, Jaffe and Jun's simple power analysis (1999)
====================================================

A smart card draws more current while it computes, and squaring and
multiplying draw different amounts. Paul Kocher, Joshua Jaffe and Benjamin
Jun showed that one power trace of a square-and-multiply exponentiation can
be read like a barcode: a square followed by a multiply is a 1 bit, a square
alone is a 0 bit.

Read a private exponent from one simulated trace.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.sidechannel.visualizers import plot_trace

# %%
# One trace
# ---------
# Squares and multiplies show up as bursts of two different heights, separated
# by quiet gaps.

keys = csk.protocols.rsa_keygen(64, seed=2)
trace = csk.sidechannel.modexp_power_trace(keys.private, 42, noise=0.1, seed=3)
print(f"{len(trace)} samples for a {keys.private.d.bit_length()}-bit exponent")

# %%
# Reading it
# ----------
# Every burst is classified by its height; "SM" is a 1 bit and "S" alone a 0.

result = csk.sidechannel.spa_attack(keys.public, trace)
print(f"first operations: {result.operations[:24]}")
assert result.success and result.exponent == keys.private.d

fig, ax = plt.subplots(figsize=(9, 3))
plot_trace(trace[:240], ax=ax, title="The start of the trace: S, M and quiet gaps")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Raise the trace noise until the attack fails. What noise level does it
# tolerate, and why does the gap between the two burst heights decide it?
#
# A worked solution is in :doc:`/exercises/sidechannel`.
