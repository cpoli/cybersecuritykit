r"""
Lucky Thirteen: a timing padding oracle in TLS (2013)
=====================================================

TLS with CBC mode checks the padding and then the MAC, and returns the same
error either way. Nadhem AlFardan and Kenneth Paterson found that the MAC
still runs over a different number of bytes: invalid padding is treated as
one byte, so the MAC covers more data and can need one more SHA-1
compression. That extra time is a padding oracle. Thirteen, the length of
the TLS header in the MAC, is what makes the boundary fall where an attacker
can use it.

Decrypt the end of a simulated TLS record from receiver timings alone.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

# %%
# The record and the receiver
# ---------------------------
# The receiver reports a time: SHA-1 compressions plus jitter.

enc_key, mac_key = bytes(range(16)), bytes(range(16, 32))
record = csk.sidechannel.tls_cbc_seal(enc_key, mac_key, b"GET / HTTP/1.1\r\n", seed=1)
receive = csk.sidechannel.lucky13_receiver(enc_key, mac_key, noise=0.25, seed=4)
times = [receive(record) for _ in range(200)]
forged = [receive(record[:-17] + bytes([record[-17] ^ v]) + record[-16:]) for v in range(1, 201)]

# %%
# The attack
# ----------
# The attacker knows the request ends with ``\r\n`` and recovers the bytes
# before it, one at a time, by finding the guess that makes the padding valid.

result = csk.sidechannel.lucky13_attack(
    receive, record[:16], record[16:32], count=6, known=b"\r\n", repeats=4, seed=0
)
print(f"recovered {result.plaintext!r} in {result.queries} queries")
assert result.plaintext == b"/1.1\r\n"

fig, ax = plt.subplots(figsize=(7, 3.5))
ax.hist(times, bins=30, alpha=0.7, label="genuine record")
ax.hist(forged, bins=30, alpha=0.7, label="last byte tampered")
ax.set_xlabel("receiver time (SHA-1 compressions)")
ax.set_ylabel("count")
ax.legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Lower ``repeats`` to 1 and raise the receiver noise to 0.5. How many bytes
# are still right? How many repeats bring the attack back?
#
# A worked solution is in :doc:`/exercises/sidechannel`.
