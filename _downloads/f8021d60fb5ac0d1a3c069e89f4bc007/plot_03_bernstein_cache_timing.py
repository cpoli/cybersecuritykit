r"""
Bernstein's AES cache-timing attack (2005)
==========================================

Fast AES software looks up tables indexed by :math:`p_i \oplus k_i`. Whether
a lookup hits the cache depends on that index, so the encryption time depends
on the key. Daniel Bernstein profiled a server he controlled with a known key,
recording the mean time for every value of every plaintext byte, then
collected the same profile from the target. The target's profile is the
reference one shifted by :math:`k_i \oplus k'_i`, and correlating the two
gives each key byte.

Recover a full 16-byte key from simulated encryption times.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.sidechannel.visualizers import plot_key_scores

# %%
# Two identical machines
# ----------------------
# The reference runs with an all-zero key; the target hides the secret.

secret = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")  # the FIPS-197 example key
reference = csk.sidechannel.cache_timing_device(bytes(16), seed=1)
target = csk.sidechannel.cache_timing_device(secret, seed=2)

# %%
# The attack
# ----------
# 8192 timed encryptions on each machine are enough here; Bernstein needed
# hundreds of millions against a real server across a network.

result = csk.sidechannel.bernstein_attack(reference, bytes(16), target, measurements=8192, seed=0)
print(f"recovered {result.key.hex()}; ranks of the true bytes: {result.ranks(secret)}")
assert result.key == secret

fig, ax = plt.subplots(figsize=(8, 3.5))
plot_key_scores(result.guesses[0], ax=ax, correct=secret[0], title="Correlation for key byte 0")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Profile the reference on a different machine model (``machine=1``) from the
# target. What happens to the ranks, and why does the attack need an
# identical machine?
#
# A worked solution is in :doc:`/exercises/sidechannel`.
