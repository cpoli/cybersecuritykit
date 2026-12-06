r"""
Splicing a request by renegotiation (Ray and Dispensa, 2009)
============================================================

TLS let a server start a new handshake inside a connection, for instance to
ask for a client certificate once it saw which page was requested, and it
treated the data before and after as one stream. Marsh Ray and Steve
Dispensa saw that nothing tied the second handshake to the first. Mallory
opens a connection, sends a prefix, then forwards the victim's handshake
through her tunnel; the server sees a renegotiation and credits Mallory's
prefix to the victim. RFC 5746 binds every renegotiation to the previous
handshake's Finished data.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.protocols.visualizers import plot_sequence_diagram

# %%
# The splice
# ----------
# Mallory's prefix ends in an unterminated header, which swallows the
# victim's request line; the victim's cookie authenticates Mallory's
# request.

attack = csk.protocols.tls_renegotiation()
print(attack.server_stream.decode())
assert attack.injected
assert attack.server_stream.startswith(b"GET /transfer?to=mallory")
assert b"Cookie: session=alice" in attack.server_stream

# %%
# The renegotiation_info extension
# --------------------------------
# The victim's ClientHello carries an empty ``renegotiation_info``, since it
# thinks this is its first handshake. The server expected Mallory's Finished
# data and aborts.

fixed = csk.protocols.tls_renegotiation(secure_renegotiation=True)
assert fixed.aborted and fixed.server_stream == b""

fig, axes = plt.subplots(1, 2, figsize=(13, 4.5))
plot_sequence_diagram(attack.transcript, ax=axes[0], title="Unbound renegotiation")
plot_sequence_diagram(fixed.transcript, ax=axes[1], title="RFC 5746: mismatch detected")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Run the patched protocol with no attacker. Does the honest client still
# connect, and what does the server receive?
#
# A worked solution is in :doc:`/exercises/protocols`.
