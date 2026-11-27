r"""
Biham and Shamir's differential fault analysis (1997)
=====================================================

Within weeks of the Bellcore attack, Eli Biham and Adi Shamir showed that
symmetric ciphers fall to faults too. Their target was DES; on AES the
simplest version flips one bit just before the last S-box. For each faulty
ciphertext byte only key guesses :math:`k` with

.. math::

   \mathrm{HW}\bigl(S^{-1}(C_j \oplus k) \oplus S^{-1}(C'_j \oplus k)\bigr) = 1

survive, and a few faults per byte leave one candidate.

Shrink the candidates for each last-round-key byte, then invert the key
schedule.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.sidechannel.visualizers import plot_dfa_candidates

# %%
# A faulty AES device
# -------------------

key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")  # the FIPS-197 C.1 key
device = csk.sidechannel.aes_fault_device(key, seed=3)
runs = [device(bytes([i]) * 16) for i in range(120)]
assert runs[0].ciphertext == csk.symmetric.aes_encrypt(bytes(16), key)

# %%
# Candidates left
# ---------------

few = csk.sidechannel.dfa_attack(runs[:20])
many = csk.sidechannel.dfa_attack(runs)
print(f"after 20 faults: {[len(c) for c in few.candidates]}")
print(f"after 120 faults: key {many.key.hex()}")
assert few.key is None and many.key == key

fig, ax = plt.subplots(figsize=(8, 3.5))
plot_dfa_candidates(few, ax=ax, title="Candidates per key byte after 20 faults")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# How many faults on average does each key byte need before one candidate is
# left? Measure it over several device seeds.
#
# A worked solution is in :doc:`/exercises/sidechannel`.
