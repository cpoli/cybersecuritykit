r"""
The Square (integral) attack on reduced AES (Daemen, Knudsen and Rijmen, 1997)
===============================================================================

Joan Daemen, Lars Knudsen and Vincent Rijmen designed Square, AES's
predecessor, and its best attack alongside it. Take a *delta-set*: 256
plaintexts equal in 15 bytes and taking every value in the 16th. After three
rounds every state byte is again balanced,

.. math::

   \bigoplus_{x \in \Lambda} E^{(3)}_K(x)_j = 0 \quad \text{for every byte } j,

so for four rounds, guess one byte of the last round key, undo the last
SubBytes for that byte across the set, and keep the guesses whose sum is
zero. Recover a full AES-128 key from four-round chosen plaintexts.
"""

# %%
import random

import matplotlib.pyplot as plt

import cybersecuritykit as csk

sym = csk.symmetric

# %%
# The integral property
# ---------------------
# It holds after three rounds and fails after four.

key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
rest = random.Random(2026).randbytes(15)
sums = {}
for r in (3, 4):
    texts = [sym.aes_encrypt(bytes([v]) + rest, key, rounds=r) for v in range(256)]
    sums[r] = sym.integral_sums(texts)
assert sums[3] == bytes(16) and sums[4] != bytes(16)

# %%
# Key recovery
# ------------
# One delta-set leaves a few false candidates per byte; a second and third
# remove them, and the key schedule runs backwards to the master key.


def oracle(block):
    return sym.aes_encrypt(block, key, rounds=4)


counts = []
for sets in (1, 2, 3):
    result = sym.square_attack(oracle, delta_sets=sets, seed=2026)
    counts.append(result.candidates)
print("candidates per byte:", counts)
assert result.key == key and result.round_key == sym.aes_key_expansion(key)[4]
assert all(c == 1 for c in counts[-1])

fig, ax = plt.subplots()
for sets, c in zip((1, 2, 3), counts, strict=True):
    ax.plot(range(16), c, "o-", label=f"{sets} delta-set{'s' * (sets > 1)}")
ax.set_xticks(range(16))
ax.set_xlabel("byte of the round-4 key")
ax.set_ylabel("surviving guesses")
ax.set_title("Square attack on 4-round AES-128")
ax.legend()
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Why does the property fail after four rounds? Follow one delta-set through
# SubBytes, ShiftRows and MixColumns, marking each byte as constant,
# all-different or balanced.
#
# A worked solution is in :doc:`/exercises/symmetric`.
