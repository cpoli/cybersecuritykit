r"""
Brumley and Boneh's remote timing attack on RSA-CRT (2003)
==========================================================

Kocher's attack needs the exponent to be applied directly to the message.
OpenSSL used the Chinese remainder theorem, so many thought timing attacks
needed physical access. David Brumley and Dan Boneh showed otherwise: when
the ciphertext's residue modulo the prime :math:`q` is tiny, the
exponentiation needs fewer extra reductions. By choosing ciphertexts just
below and just above guesses for :math:`q`, an attacker on the network learns
:math:`q` one bit at a time.

Factor a toy 128-bit modulus from simulated server response times.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.sidechannel.visualizers import plot_bit_margins

# %%
# The server
# ----------
# A simulated RSA-CRT decryption server; each response time carries network
# jitter.

keys = csk.protocols.rsa_keygen(128, seed=0)
server = csk.sidechannel.crt_timing_server(keys.private, noise=1.0, seed=1)

# %%
# The attack
# ----------
# Each guess is timed over a neighbourhood of 64 consecutive values. A small
# gap between :math:`g` and :math:`g` with the next bit set means the bit is 1.

result = csk.sidechannel.brumley_boneh_attack(keys.public, server, neighborhood=64)
print(f"factor found after {result.queries} queries: {result.factor}")
assert result.success and keys.public.n % result.factor == 0
assert result.factor == min(keys.private.p, keys.private.q)

fig, ax = plt.subplots(figsize=(8, 3.5))
plot_bit_margins(result, ax=ax, title="Brumley-Boneh: margin per bit of q (positive = 1)")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Shrink the neighbourhood to 8. Does the attack still succeed? Then raise
# ``samples`` to 8 at the smaller neighbourhood: which costs fewer queries?
#
# A worked solution is in :doc:`/exercises/sidechannel`.
