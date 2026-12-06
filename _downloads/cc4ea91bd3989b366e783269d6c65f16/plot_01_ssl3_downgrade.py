r"""
Authenticating the negotiation (SSL 3.0, 1996)
==============================================

In SSL 2.0 the client's list of cipher suites travelled in the clear and
nothing checked it later. An attacker on the path could strike every strong
suite, and client and server would agree on 40-bit export encryption without
noticing. Paul Kocher, Alan Freier and Phil Karlton's SSL 3.0 ends the
handshake with *Finished* messages that MAC the entire transcript under the
new master secret, so a tampered hello is detected before any data flows.

Downgrade an SSL 2.0-style negotiation, then repeat the attack against a
handshake that checks Finished.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.protocols.visualizers import plot_sequence_diagram

# %%
# Without a transcript MAC
# ------------------------

v2 = csk.protocols.ssl_negotiate(version=2)
print("chosen:", v2.chosen)
assert v2.downgraded and not v2.detected
assert v2.chosen == "DHE_RSA_EXPORT_DES40_SHA"

honest = csk.protocols.ssl_negotiate(attacker=False)
assert honest.chosen == csk.protocols.CIPHER_SUITES[0]

# %%
# With Finished
# -------------
# The client's Finished covers the hello it sent; the server's view of the
# hello differs, so the MAC fails and the server aborts.

v3 = csk.protocols.ssl_negotiate(version=3)
assert v3.detected and v3.chosen is None

fig, axes = plt.subplots(1, 2, figsize=(13, 4))
plot_sequence_diagram(v2.transcript, ax=axes[0], title="SSL 2.0: export suite accepted")
plot_sequence_diagram(v3.transcript, ax=axes[1], title="SSL 3.0: Finished does not verify")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Configure a server that supports only export suites and run an honest
# SSL 3.0 handshake. Which suite is chosen, and is anything detected? What
# does that say about what Finished protects?
#
# A worked solution is in :doc:`/exercises/protocols`.
