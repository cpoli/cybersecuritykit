r"""
The Feistel network (Feistel, 1973)
===================================

Horst Feistel's construction at IBM, the core of Lucifer and then DES, builds
an invertible cipher from any round function, invertible or not. Split the
block into halves and iterate

.. math::

   L_{i+1} = R_i, \qquad R_{i+1} = L_i \oplus F(R_i, K_i).

Running the rounds with the keys reversed undoes them, because XOR cancels
:math:`F` without inverting it. Show that the toy round function is far from
a permutation, that the cipher still decrypts, and how diffusion grows with
the number of rounds.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

sym = csk.symmetric

# %%
# A round function that loses information
# ---------------------------------------
# Squaring modulo 256 hits only part of the 256 byte values, so it cannot be
# inverted. Three Feistel rounds built on it still permute all :math:`2^{16}`
# blocks.


def lossy(x, key):
    return (x * x + key) % 256


def three_rounds(block):
    left, right = block >> 8, block & 0xFF
    for key in (0x3A, 0x94, 0xD6):
        left, right = right, left ^ lossy(right, key)
    return left << 8 | right


image = {lossy(x, 0) for x in range(256)}
outputs = {three_rounds(block) for block in range(1 << 16)}
print(f"F hits {len(image)} of 256 values; the cipher hits {len(outputs)} of 65536")
assert len(image) < 256 and len(outputs) == 1 << 16

# %%
# The package's toy cipher
# ------------------------
# :func:`~cybersecuritykit.symmetric.systems.feistel.feistel_encrypt` uses an S-box round
# function, a bijection, because the slide attack later needs to invert it.

keys = sym.feistel_round_keys(8, 8, seed=2026)
for block in (0x0000, 0x1234, 0xFFFF):
    assert sym.feistel_decrypt(sym.feistel_encrypt(block, keys, 8), keys, 8) == block

# %%
# Diffusion by round
# ------------------
# After one round the new left half is the old right half, so a flipped bit
# there moves without spreading; after a few rounds a flipped bit reaches
# about half of the 16 output bits.

rounds = list(range(1, 9))
means = []
for r in rounds:
    round_keys = sym.feistel_round_keys(r, 8, seed=2026)
    result = sym.avalanche(
        lambda block, k=round_keys: sym.feistel_encrypt(block, k, 8), 16, samples=200, seed=1
    )
    means.append(result.mean_flipped)
print([round(m, 2) for m in means])
assert means[0] < 6 and abs(means[-1] - 8) < 1

fig, ax = plt.subplots()
ax.plot(rounds, means, "o-", color="#2563eb", label="Feistel, 16-bit block")
ax.axhline(8, ls="--", color="#94a3b8", label="ideal: 8 bits")
ax.set_xlabel("rounds")
ax.set_ylabel("output bits flipped by one input bit")
ax.set_title("Diffusion in a Feistel network")
ax.legend()
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Write out two Feistel rounds by hand and show that decrypting with the keys
# in reverse order recovers :math:`(L_0, R_0)` for any function :math:`F`.
#
# A worked solution is in :doc:`/exercises/symmetric`.
