r"""
Kocher's timing attack on modular exponentiation (1996)
=======================================================

Paul Kocher noticed that a smart card computing :math:`m^d \bmod n` takes a
slightly different time for every message, because some Montgomery products
need an extra subtraction and some do not. Knowing the top bits of :math:`d`,
an attacker can replay the computation for every message she timed and
predict whether the *next* operation would be slow under each guess for the
next bit. Only the right guess splits the messages into a slow and a fast
group whose mean times really differ.

Time 2000 messages on a simulated device with a toy 48-bit key, then read the
exponent from the timings alone.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.sidechannel.visualizers import plot_bit_margins

# %%
# The device
# ----------
# Each Montgomery product costs one time unit, plus one when its final
# subtraction runs; Gaussian noise with standard deviation 1 blurs the total.

keys = csk.protocols.rsa_keygen(48, seed=3)
device = csk.sidechannel.modexp_timing_device(keys.private, noise=1.0, seed=1)
print(f"d has {keys.private.d.bit_length()} bits")

# %%
# The attack
# ----------
# For each bit the attack compares the mean-time gap of the two predicted
# splits. A positive margin means the bit is 1.

result = csk.sidechannel.kocher_timing_attack(keys.public, device, messages=2000, seed=0)
print(f"recovered d from {result.queries} timings: {result.exponent == keys.private.d}")
assert result.success and result.exponent == keys.private.d

fig, ax = plt.subplots(figsize=(8, 3.5))
plot_bit_margins(result, ax=ax, title="Kocher: margin per exponent bit (positive = 1)")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Raise the device noise to 4 and lower the number of messages until the
# attack fails. How does the number of timings needed grow with the noise?
#
# A worked solution is in :doc:`/exercises/sidechannel`.
