r"""
Heartbleed (CVE-2014-0160, 2014)
================================

TLS heartbeats (RFC 6520) let a peer send a payload with a 16-bit length and
get the same bytes back. OpenSSL 1.0.1 trusted the length field: it copied
``claimed`` bytes from the request buffer whatever the record actually held,
so a 1-byte payload claiming 65535 returned up to 64 KiB of the server's
heap, private keys and session cookies included. The leak per request is

.. math::

   \text{leaked} = \text{claimed} - \lvert\text{payload}\rvert.

The fix drops any heartbeat whose claimed length exceeds the record. The toy
server holds a 16-byte record buffer followed by a 32-byte secret; there is
no TLS, only the length check that was missing.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.software.visualizers import plot_leak

sw = csk.software
seed = 2014
secret = sw.heartbleed_secret(seed)

# %%
# An honest heartbeat
# -------------------

honest = sw.heartbleed(b"bird", 4, seed=seed)
print(honest.response, honest.leaked)
assert honest.response == b"bird" and honest.leaked == b""

# %%
# Claiming more than was sent
# ---------------------------

bled = sw.heartbleed(b"bird", sw.HEARTBLEED_MAX, seed=seed)
print(f"{len(bled.leaked)} bytes leaked: {bled.leaked!r}")
assert secret in bled.leaked
assert len(bled.leaked) == sw.HEARTBLEED_MAX - 4

# %%
# The patched server
# ------------------

fixed = sw.heartbleed(b"bird", sw.HEARTBLEED_MAX, patched=True, seed=seed)
print("patched response:", fixed.response)
assert fixed.response == b""

# %%
# Leak size against the claimed length
# ------------------------------------

claims = list(range(4, sw.HEARTBLEED_MAX + 1, 4))
leaked = [len(sw.heartbleed(b"bird", c, seed=seed).leaked) for c in claims]
assert leaked == [c - 4 for c in claims]

fig, (left, right) = plt.subplots(1, 2, figsize=(10, 3.5))
left.plot(claims, leaked, "o-")
left.set_xlabel("claimed length")
left.set_ylabel("bytes leaked")
left.set_title("Leak per heartbeat")
plot_leak(bled, ax=right)
fig.suptitle("Heartbleed against the toy heartbeat server")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# A real heartbeat could claim 65535 bytes. How many requests would an
# attacker need to read 1 MiB of heap, and why did that make revoking every
# certificate on affected servers necessary?
#
# A worked solution is in :doc:`/exercises/software`.
