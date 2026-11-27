r"""
Starting a conversation with someone offline (X3DH, 2016)
=========================================================

Moxie Marlinspike and Trevor Perrin's Extended Triple Diffie-Hellman lets
Alice send an encrypted first message to Bob while Bob's phone is off. Bob
has left a bundle on the server: a long-term identity key, a signed prekey
and a stack of one-time prekeys. Alice combines three or four
Diffie-Hellman results into one key; the identity keys authenticate both
sides and the ephemeral and one-time keys give forward secrecy.

.. math::

   SK = \mathrm{KDF}\bigl(DH(IK_A, SPK_B) \,\|\, DH(EK_A, IK_B) \,\|\,
        DH(EK_A, SPK_B) \,\|\, DH(EK_A, OPK_B)\bigr)

Run X3DH with and without a one-time prekey, then let a malicious server
swap in its own prekey.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.protocols.visualizers import plot_sequence_diagram

# %%
# Agreeing on the first key
# -------------------------

full = csk.protocols.x3dh(seed=1)
assert full.signature_valid and full.alice_key == full.bob_key
no_opk = csk.protocols.x3dh(one_time_prekey=False, seed=1)
assert no_opk.alice_key == no_opk.bob_key and not no_opk.one_time_prekey
print("SK with OPK:   ", full.alice_key.hex()[:24], "...")
print("SK without OPK:", no_opk.alice_key.hex()[:24], "...")

# %%
# A server that swaps the prekey
# ------------------------------
# The signature over the prekey is what stops the server from running a
# man-in-the-middle with its own key: Alice aborts before sending anything.

forged = csk.protocols.x3dh(forge_prekey=True, seed=1)
assert not forged.signature_valid and forged.alice_key == b""

fig, axes = plt.subplots(1, 2, figsize=(12, 4))
plot_sequence_diagram(full.transcript, ax=axes[0], title="X3DH with a one-time prekey")
plot_sequence_diagram(forged.transcript, ax=axes[1], title="Forged signed prekey")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Run X3DH twice without a one-time prekey, with the same seed. Do you get the
# same key? Why do real servers hand out each one-time prekey only once?
#
# A worked solution is in :doc:`/exercises/protocols`.
