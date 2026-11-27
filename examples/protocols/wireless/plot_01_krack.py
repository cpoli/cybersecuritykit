r"""
Reinstalling a key in WPA2 (KRACK, 2017)
========================================

The WPA2 four-way handshake had a machine-checked proof, yet Mathy Vanhoef
and Frank Piessens broke it. The proof covered the key's secrecy, not the
state machine around it: when message 3 is retransmitted the client
reinstalls the key and resets the packet number, the nonce of the
encryption protocol. An attacker who blocks message 4 and replays message 3
makes the client reuse keystreams, and two ciphertexts under one keystream
XOR to the XOR of their plaintexts.

.. math::

   c_1 \oplus c_2 = (p_1 \oplus k) \oplus (p_2 \oplus k) = p_1 \oplus p_2.

Trigger the reinstallation, recover a frame from a known header, and apply
the patch.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.protocols.visualizers import plot_nonce_reuse, plot_sequence_diagram

# %%
# Replaying message 3
# -------------------
# The first frame is a predictable ARP header for the RFC 5737 address
# 192.0.2.1, so the attacker knows its plaintext.

attack = csk.protocols.krack_attack()
print("packet numbers:", attack.nonces, "reused pairs:", attack.reused)
print("recovered:", attack.recovered)
assert attack.reused == ((0, 2), (1, 3))
assert attack.recovered == b"POST /login.test password=correct-horse!"

# %%
# The patch
# ---------
# A patched client ignores message 3 for a key it already installed, so the
# packet numbers keep increasing.

patched = csk.protocols.krack_attack(patched=True)
assert patched.nonces == (1, 2, 3, 4) and patched.reused == () and patched.recovered is None

fig, axes = plt.subplots(1, 2, figsize=(13, 4.5))
plot_sequence_diagram(attack.transcript, ax=axes[0], title="Blocked message 4, replayed message 3")
plot_nonce_reuse(attack, ax=axes[1])
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Replay message 3 after only one frame (``reinstall_after=1``). Which frames
# share a keystream, and can the attacker still use the known first frame?
#
# A worked solution is in :doc:`/exercises/protocols`.
