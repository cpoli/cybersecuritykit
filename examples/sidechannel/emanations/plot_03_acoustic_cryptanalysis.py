r"""
Genkin, Shamir and Tromer's acoustic cryptanalysis of RSA (2014)
================================================================

Laptops whine, and the pitch of the whine depends on what the processor
computes. Daniel Genkin, Adi Shamir and Eran Tromer recorded a laptop running
GnuPG and extracted 4096-bit RSA keys from the sound. They chose ciphertexts
so that, during decryption modulo :math:`q`, the residue's bit pattern
depends on one bit of :math:`q`, and that changed the tone.

Recover a toy prime one bit at a time from simulated tones.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.sidechannel.visualizers import plot_bit_margins

# %%
# The decrypting laptop
# ---------------------
# Its tone drops slightly with the Hamming weight of :math:`c \bmod q`.

keys = csk.protocols.rsa_keygen(64, seed=1)
device = csk.sidechannel.acoustic_decryption_device(keys.private, noise=0.2, seed=2)

# %%
# The attack
# ----------
# Each chosen ciphertext is listened to 16 times.

result = csk.sidechannel.acoustic_attack(keys.public, device, repeats=16)
print(f"factor {result.factor} after {result.queries} decryptions")
assert result.success and result.factor == keys.private.q

fig, ax = plt.subplots(figsize=(8, 3.5))
plot_bit_margins(result, ax=ax, title="Acoustic: margin per bit of q (positive = 1)")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Lower ``repeats`` until the attack starts failing on some keys. How does
# the needed number of repeats change with the noise?
#
# A worked solution is in :doc:`/exercises/sidechannel`.
