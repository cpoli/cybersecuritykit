r"""
Fluhrer, Mantin and Shamir on RC4 and WEP (2001)
================================================

WEP encrypts each packet with RC4 under :math:`\mathrm{IV} \| K`, with a
3-byte IV sent in the clear. Scott Fluhrer, Itsik Mantin and Adi Shamir
showed that IVs of the form :math:`(A + 3, 255, X)` leak secret byte
:math:`K[A]`: with probability about :math:`e^{-3} \approx 5\%` the key
scheduling leaves the first output byte :math:`z_1` determined by the
state after step :math:`A + 3`, so

.. math::

   K[A] = S^{-1}_{A+3}[z_1] - j_{A+2} - S_{A+2}[A+3] \pmod{256},

and voting over many packets recovers it. The first plaintext byte is the
known SNAP header ``0xAA``. Recover a 40-bit WEP key from simulated packets.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

sym = csk.symmetric

# %%
# RC4 vectors
# -----------
# RFC 6229, key ``0102030405``.

assert sym.rc4_keystream(bytes.fromhex("0102030405"), 16).hex() == (
    "b2396305f03dc027ccc3524a0a1118a8"
)

# %%
# Weak IVs
# --------
# One packet for each weak IV, all carrying a payload that begins with the
# SNAP header.

secret = bytes.fromhex("1337c0de42")
packets = [sym.wep_encrypt(iv, secret, b"\xaa\xaa\x03payload") for iv in sym.fms_weak_ivs(5)]
result = sym.fms_attack(packets, key_length=5)
print(f"recovered {result.key.hex()} from {result.packets} packets; votes {result.votes}")
assert result.key == secret

# Fewer packets per key byte.
fractions = [0.1, 0.2, 0.3, 0.5, 0.75, 1.0]
correct = []
for f in fractions:
    keep = [p for p in packets if p.iv[2] < round(256 * f)]
    guess = sym.fms_attack(keep, key_length=5).key
    correct.append(sum(a == b for a, b in zip(guess, secret, strict=True)))
print(correct)
assert correct[-1] == 5

fig, ax = plt.subplots()
ax.plot([round(256 * f) for f in fractions], correct, "o-", color="#2563eb")
ax.set_xlabel("weak IVs per key byte")
ax.set_ylabel("key bytes recovered (of 5)")
ax.set_title("FMS attack on a 40-bit WEP key")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Why does the attack need the key bytes in order? What happens to the
# votes for :math:`K[1]` if :math:`K[0]` is guessed wrong?
#
# A worked solution is in :doc:`/exercises/symmetric`.
