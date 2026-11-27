r"""
The slide attack (Biryukov and Wagner, 1999)
============================================

Alex Biryukov and David Wagner attacked ciphers whose rounds are all the
same, however many there are. If every round is :math:`F_K`, a pair with
:math:`P' = F_K(P)` slides: then also

.. math::

   C' = F_K(C),

because :math:`E = F_K^r` commutes with :math:`F_K`. For a Feistel cipher a
slid pair is visible from the halves, :math:`L' = R` and :math:`R'_C = L_C`,
and from it the round key falls out. Among :math:`2^{n/2}` known plaintexts
one slid pair is expected, whatever the number of rounds.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

sym = csk.symmetric

# %%
# More rounds do not help
# -----------------------
# The toy Feistel cipher on 16-bit blocks with one repeated round key.

key = 0xA7
rounds = [4, 16, 64, 256]
for r in rounds:
    keys = (key,) * r
    result = sym.slide_attack(lambda p, keys=keys: sym.feistel_encrypt(p, keys, 8), 8, 1024)
    print(f"{r:3d} rounds: key {result.key:#04x} from {result.slid_pairs} slid pairs")
    assert result.key == key

# %%
# Independent round keys stop it
# ------------------------------
# Without self-similarity nothing slides.

independent = sym.feistel_round_keys(16, 8, seed=2026)
assert sym.slide_attack(lambda p: sym.feistel_encrypt(p, independent, 8), 8, 1024).key is None

sizes = [64, 128, 256, 512, 1024, 2048]
keys = (key,) * 32
successes = []
for n in sizes:
    wins = sum(
        sym.slide_attack(lambda p: sym.feistel_encrypt(p, keys, 8), 8, n, seed=s).key == key
        for s in range(20)
    )
    successes.append(wins / 20)
print(successes)
assert successes[0] < successes[-1] and successes[-1] > 0.8

fig, ax = plt.subplots()
ax.plot(sizes, successes, "o-", color="#2563eb")
ax.axvline(256, ls="--", color="#94a3b8", label="2^(n/2) = 256")
ax.set_xscale("log", base=2)
ax.set_xlabel("known plaintexts")
ax.set_ylabel("success rate (20 trials)")
ax.set_title("Slide attack on a 32-round Feistel cipher")
ax.legend()
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Why does about :math:`2^{n/2}` known plaintexts give one slid pair? Count
# the pairs and the probability that a given pair slides.
#
# A worked solution is in :doc:`/exercises/symmetric`.
