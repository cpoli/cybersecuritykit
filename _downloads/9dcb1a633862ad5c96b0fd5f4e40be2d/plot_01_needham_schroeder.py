r"""
A key server for a whole network (Needham-Schroeder, 1978)
==========================================================

Roger Needham and Michael Schroeder asked how two computers that each share
a long-term key only with a trusted server could obtain a fresh key for a
conversation. Their symmetric-key protocol has five messages: Alice asks the
server for a key, the server returns it sealed for Alice together with a
*ticket* sealed for Bob, Alice forwards the ticket, and a nonce handshake
confirms that both hold the key.

Run the protocol, check that both ends hold the same session key, and look
at what Bob's ticket does *not* contain: anything that tells him the key is
new.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.protocols.visualizers import plot_sequence_diagram

# %%
# One run of the protocol
# -----------------------
# ``{X}K`` is X encrypted and authenticated under key K; ``Na`` and ``Nb``
# are nonces.

run = csk.protocols.needham_schroeder(seed=1)
for message in run.transcript:
    print(message)
assert run.completed and len(run.transcript) == 5

# %%
# What each message proves
# ------------------------
# Alice's nonce ``Na`` comes back inside message 2, so she knows the server's
# answer is fresh. Bob's ticket ``{Kab, A}Kbs`` carries no nonce or time of
# his: he cannot tell this ticket from one recorded years ago, which is the
# flaw Denning and Sacco exploited (the next example).

assert "Na" in run.transcript[1].label
assert run.transcript[2].label == "{Kab, A}Kbs"
assert run.timestamp is None

fig, ax = plt.subplots(figsize=(7, 4))
plot_sequence_diagram(run.transcript, ax=ax, title="Needham-Schroeder symmetric-key protocol")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Run the protocol with two different seeds. Which fields of the result
# change, and which messages in the transcript stay the same?
#
# A worked solution is in :doc:`/exercises/protocols`.
