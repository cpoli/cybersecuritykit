r"""
The Data Encryption Standard (NBS, 1977)
========================================

In 1977 the US National Bureau of Standards published DES, IBM's 16-round
Feistel cipher on 64-bit blocks with a 56-bit key. Its eight S-boxes were
designed, it later emerged, to resist differential cryptanalysis, then known
only inside IBM and the NSA. Two algebraic facts hold for every key:

.. math::

   E_{\bar K}(\bar P) = \overline{E_K(P)}, \qquad E_{K_w}(E_{K_w}(P)) = P

for the complement and for the four weak keys :math:`K_w`. Check the textbook
vector, both properties, and how fast DES diffuses round by round.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

sym = csk.symmetric
MASK = (1 << 64) - 1

# %%
# Published vectors
# -----------------
# The worked example traced by hand in many textbooks, and the first ECB block
# of FIPS 81, Appendix B.

assert sym.des_encrypt(0x0123456789ABCDEF, 0x133457799BBCDFF1) == 0x85E813540F0AB405
assert sym.des_encrypt(0x4E6F772069732074, 0x0123456789ABCDEF) == 0x3FA40E8A984D4815
assert sym.des_decrypt(0x85E813540F0AB405, 0x133457799BBCDFF1) == 0x0123456789ABCDEF

# %%
# Complementation and weak keys
# -----------------------------
# Complementing key and plaintext complements the ciphertext, which halves an
# exhaustive search. A weak key makes encryption an involution.

key, block = 0x133457799BBCDFF1, 0x0123456789ABCDEF
assert sym.des_encrypt(block ^ MASK, key ^ MASK) == sym.des_encrypt(block, key) ^ MASK
weak = 0x0101010101010101
assert sym.des_encrypt(sym.des_encrypt(block, weak), weak) == block

# %%
# Diffusion by round
# ------------------
# DES needs about five rounds before a flipped plaintext bit reaches half of
# the 64 output bits; it has sixteen.

rounds = list(range(1, 9))
means = []
for r in rounds:
    result = sym.avalanche(
        lambda p, r=r: sym.des_encrypt(p, key, rounds=r), 64, samples=20, seed=2026
    )
    means.append(result.mean_flipped)
print([round(m, 1) for m in means])
assert means[0] < 16 and abs(means[-1] - 32) < 3

fig, ax = plt.subplots()
ax.plot(rounds, means, "o-", color="#2563eb", label="DES")
ax.axhline(32, ls="--", color="#94a3b8", label="ideal: 32 bits")
ax.set_xlabel("rounds")
ax.set_ylabel("output bits flipped by one input bit")
ax.set_title("Avalanche in reduced-round DES")
ax.legend()
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Use the complementation property to test two keys, :math:`K` and
# :math:`\bar K`, with a single encryption from one chosen-plaintext pair
# :math:`(P, C_1)`, :math:`(\bar P, C_2)`.
#
# A worked solution is in :doc:`/exercises/symmetric`.
