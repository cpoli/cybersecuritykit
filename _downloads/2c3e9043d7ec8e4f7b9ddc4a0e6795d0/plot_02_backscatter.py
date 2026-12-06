r"""
Backscatter analysis (Moore, Voelker and Savage, 2001)
======================================================

A victim of a spoofed flood answers each packet to its forged source, so its
replies, the *backscatter*, land uniformly over IPv4. Moore, Voelker and
Savage watched a /8, one 256th of the space, and scaled up what they saw:
:math:`\hat R = (2^{32}/n) \cdot \text{observed}/T`. Over three weeks of
February 2001 they inferred more than 12,000 attacks on more than 5,000
targets.

Estimate a flood's rate from telescopes of different sizes, and from a
victim that answers only half its packets.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

network = csk.network

# %%
# A /8 telescope
# --------------

slash8 = network.backscatter(attack_rate=1000.0, duration=60.0, telescope_bits=8, seed=1)
assert slash8.relative_error < 0.2
print(f"saw {slash8.observed} of {slash8.sent}; estimate {slash8.estimated_rate:.0f} pps")

# %%
# Smaller telescopes, and a quiet victim
# --------------------------------------

bits = [8, 10, 12, 14, 16]
errors = [
    sum(network.backscatter(telescope_bits=b, seed=s).relative_error for s in range(20)) / 20
    for b in bits
]
assert errors[0] < errors[-1]
half = network.backscatter(reply=0.5, seed=1)
assert half.estimated_rate < 600

fig, ax = plt.subplots(figsize=(7, 3.8))
ax.plot([f"/{b}" for b in bits], errors, "o-", color="#2563eb")
ax.set(xlabel="telescope", ylabel="mean relative error", title="1000 pps for 60 s, 20 seeds")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# The count a telescope sees is binomial. Work out the standard deviation of
# the estimate for a /16 telescope and a 60-second, 1000-pps attack, and
# check it against the simulation.
#
# A worked solution is in :doc:`/exercises/network`.
