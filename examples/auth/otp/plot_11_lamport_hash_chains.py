r"""
Hash-chain one-time passwords (Lamport, 1981)
=============================================

A password sent over a line can be recorded and replayed. Leslie Lamport
proposed passwords that are each used once, taken from a hash chain run
backwards. The user computes :math:`x_i = H^i(s)` from a secret :math:`s`, the
server stores only :math:`x_n`, and the :math:`k`-th login sends
:math:`x_{n-k}`, accepted when

.. math::

   H(x_{n-k}) = x_{n-k+1},

after which the server stores :math:`x_{n-k}`. An eavesdropper holds only
values the server has already moved past, and the next one is a preimage
away. Run a chain of logins, replay a recorded one, and count the hashes.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.auth.visualizers import plot_lamport_work

auth = csk.auth

# %%
# A chain of logins
# -----------------
# Eight logins use the chain from :math:`x_7` down to :math:`x_0`; after the
# last one the server accepts nothing until the user enrols a new chain.

n = 8
secret = b"enrolment secret"
chain = auth.lamport_chain(secret, n)
server = auth.lamport_server(secret, n)
for k in range(n - 1, -1, -1):
    result = auth.lamport_verify(server, chain[k])
    assert result.accepted and result.server.last == chain[k]
    server = result.server
print("logins left:", server.remaining)
assert server.remaining == 0
assert not auth.lamport_verify(server, chain[0]).accepted

# %%
# Replay fails
# ------------
# An eavesdropper records the first login and replays it at the second. The
# server now expects a preimage of what it recorded, so the replay fails.

server = auth.lamport_server(secret, n)
recorded = chain[n - 1]
server = auth.lamport_verify(server, recorded).server
replay = auth.lamport_verify(server, recorded)
print("replayed login accepted:", replay.accepted)
assert not replay.accepted and replay.server == server
assert auth.lamport_verify(server, chain[n - 2]).accepted

ax = plot_lamport_work(100)
ax.set_title("Hashes per login on a 100-step chain")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Recomputing :math:`x_{n-k}` from :math:`s` costs the user :math:`n - k`
# hashes. Show that storing :math:`\sqrt{n}` evenly spaced checkpoints of the
# chain cuts the cost of any login to at most about :math:`\sqrt{n}` hashes.
#
# A worked solution is in :doc:`/exercises/auth`.
