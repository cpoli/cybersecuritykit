r"""
CBC-MAC and its variable-length forgery (Bellare, Kilian and Rogaway, 1994)
===========================================================================

CBC-MAC authenticates a message by CBC-encrypting it with a zero IV and
keeping the last block. Mihir Bellare, Joe Kilian and Phillip Rogaway proved
it secure for messages of one fixed length, and the restriction is real:
from two tagged messages an attacker splices a third. If
:math:`T_1 = \mathrm{MAC}(M_1)` and :math:`M_2 = B_1 \| \dots \| B_n` has tag
:math:`T_2`, then

.. math::

   \mathrm{MAC}\bigl(M_1 \,\|\, (B_1 \oplus T_1) \,\|\, B_2 \| \dots \| B_n\bigr) = T_2 .

Forge a tag under AES and watch length prefixing stop it.
"""

# %%
import random

import matplotlib.pyplot as plt

import cybersecuritykit as csk

sym = csk.symmetric

# %%
# The splice
# ----------
# The attacker asks for tags on two messages and never sees the key.

cipher = sym.aes_cipher(bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"))
m1 = b"pay alice 10 EUR"
m2 = b"pay mallory 1000" + b" EUR, approved. "
t1, t2 = sym.cbc_mac(cipher, m1), sym.cbc_mac(cipher, m2)
forgery = sym.cbc_mac_forge(m1, t1, m2, t2)
print(forgery.message)
assert forgery.message not in (m1, m2)
assert sym.cbc_mac(cipher, forgery.message) == forgery.tag == t2

# %%
# Length prefixing
# ----------------
# Prepending the message length makes the set of messages prefix-free, and
# the same splice no longer verifies. Try many random message pairs.

rng = random.Random(2026)
raw_ok = prefixed_ok = 0
trials = 50
for _ in range(trials):
    a, b = rng.randbytes(16), rng.randbytes(32)
    f = sym.cbc_mac_forge(a, sym.cbc_mac(cipher, a), b, sym.cbc_mac(cipher, b))
    raw_ok += sym.cbc_mac(cipher, f.message) == f.tag
    pa = sym.cbc_mac(cipher, a, length_prefix=True)
    pb = sym.cbc_mac(cipher, b, length_prefix=True)
    g = sym.cbc_mac_forge(a, pa, b, pb)
    prefixed_ok += sym.cbc_mac(cipher, g.message, length_prefix=True) == g.tag
print(f"forgeries accepted: raw {raw_ok}/{trials}, length-prefixed {prefixed_ok}/{trials}")
assert raw_ok == trials and prefixed_ok == 0

fig, ax = plt.subplots()
ax.bar(["raw CBC-MAC", "length-prefixed"], [raw_ok, prefixed_ok], color=["#dc2626", "#2563eb"])
ax.set_ylabel(f"spliced forgeries accepted (of {trials})")
ax.set_title("CBC-MAC is secure only for prefix-free messages")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Show that raw CBC-MAC also allows a forgery from a single one-block
# message :math:`M` with tag :math:`T`: find the tag of the two-block
# message :math:`M \| (M \oplus T)` without querying it.
#
# A worked solution is in :doc:`/exercises/symmetric`.
