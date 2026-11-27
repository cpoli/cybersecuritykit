r"""
Binding identities to keys (SIGMA, 2003)
========================================

Signing the Diffie-Hellman values stops a man in the middle from changing
them, but a signature alone does not say *who the key is shared with*. In the
"identity misbinding" attack Mallory forwards Alice's messages to Bob, but
replaces Alice's signature with her own. Bob ends up sharing a key with
Alice while believing he talks to Mallory, so anything he credits to Mallory
was in fact sent by Alice.

Hugo Krawczyk's SIGMA ("SIGn-and-MAc") adds a MAC of the sender's own
identity under a key derived from the shared secret. Mallory can sign her
name but cannot MAC it under a key she does not know. SIGMA is the basis of
IKE and of the TLS 1.3 handshake.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.protocols.visualizers import plot_sequence_diagram

# %%
# Signed Diffie-Hellman without identity binding
# ----------------------------------------------
# Alice believes she shares a key with Bob, and she does; Bob believes he
# shares it with Mallory.

plain = csk.protocols.signed_dh(seed=1)
print(f"Alice's peer: {plain.alice_peer}, Bob's peer: {plain.bob_peer}")
assert plain.keys_match and plain.misbinding

# %%
# SIGMA: sign the values, MAC the identity
# ----------------------------------------
# The MAC Bob receives covers Alice's name, not Mallory's, so Bob rejects
# the session instead of binding it to the wrong peer.

sigma = csk.protocols.signed_dh(sigma=True, seed=1)
print(f"Alice's peer: {sigma.alice_peer}, Bob's peer: {sigma.bob_peer}")
assert sigma.bob_peer is None and not sigma.misbinding

honest = csk.protocols.signed_dh(sigma=True, attacker=False, seed=1)
assert honest.alice_peer == "B" and honest.bob_peer == "A"

fig, axes = plt.subplots(1, 2, figsize=(12, 4))
plot_sequence_diagram(plain.transcript, ax=axes[0], title="Signed DH: Bob binds to M")
plot_sequence_diagram(sigma.transcript, ax=axes[1], title="SIGMA: the MAC names A")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Compare the honest runs of both variants (``attacker=False``). Do they agree
# on the peers? What does that say about testing a protocol only against
# honest runs?
#
# A worked solution is in :doc:`/exercises/protocols`.
