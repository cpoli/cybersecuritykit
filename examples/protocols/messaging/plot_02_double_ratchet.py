r"""
Keys that heal after a compromise (the double ratchet, 2016)
============================================================

After X3DH, Signal's double ratchet derives a new key for every message. A
symmetric chain ratchet steps the chain key through HMAC, so stolen state
cannot recompute earlier keys (forward secrecy). Each time the conversation
changes direction the new sender draws a fresh Diffie-Hellman key and mixes
the result into the root key, so an attacker who copied the state loses it
at the next round trip (post-compromise security).

Run a conversation, then copy Alice's state in the middle of it and see
which messages the attacker can read.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.protocols.visualizers import plot_ratchet_compromise

# %%
# A conversation
# --------------
# Each change of direction is one Diffie-Hellman ratchet step; consecutive
# messages from one sender move along a chain.

session = csk.protocols.double_ratchet("AABBBAB", seed=1)
assert all(session.decrypted) and session.dh_steps == 4
for m in session.messages:
    print(m.sender, "chain index", m.chain_index, m.plaintext)

# %%
# Stealing the state
# ------------------
# The attacker copies Alice's state just before message 3. She reads Bob's
# current chain, but not the earlier messages, and not anything after Alice
# sends with a new key.

stolen = csk.protocols.ratchet_compromise("AABBBAAB", compromised_at=3, seed=1)
print(stolen.decryptable)
assert stolen.decryptable == (False, False, False, True, True, False, False, False)

fig, ax = plt.subplots(figsize=(8, 3))
plot_ratchet_compromise(stolen, ax=ax)
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# For the conversation ``"AABBBAAB"`` count the readable messages for every
# compromise point. Where does a compromise do the most damage, and why?
#
# A worked solution is in :doc:`/exercises/protocols`.
