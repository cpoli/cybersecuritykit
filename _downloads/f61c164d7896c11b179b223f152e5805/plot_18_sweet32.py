r"""
Sweet32: birthday attacks on 64-bit blocks (Bhargavan and Leurent, 2016)
========================================================================

Karthikeyan Bhargavan and Gaëtan Leurent turned the birthday bound into a
practical attack on 3DES and Blowfish in TLS and OpenVPN. In CBC two equal
ciphertext blocks :math:`C_i = C_j` give

.. math::

   P_i \oplus P_j = C_{i-1} \oplus C_{j-1},

so a secret that repeats in many requests, such as a cookie, leaks when it
collides with a known block. Among :math:`N` blocks of :math:`n` bits about
:math:`N^2 / 2^{n+1}` collide, so :math:`2^{n/2}` blocks suffice. With a
24-bit toy Feistel block, that is a few thousand.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.symmetric.visualizers import plot_collisions

sym = csk.symmetric

# %%
# Traffic at growing volume
# -------------------------
# Even positions carry the 3-byte secret, odd positions known filler.

cipher = sym.feistel_cipher(sym.feistel_round_keys(8, 12, seed=2026), 12)
volumes = [1000, 2000, 4000, 8000, 16000, 32000]
results = [sym.sweet32_attack(cipher, b"pw!", blocks=n, seed=1) for n in volumes]
for r in results:
    print(
        f"{r.blocks:6d} blocks: {r.collisions:3d} collisions "
        f"(expected {r.expected_collisions:6.1f}), secret {r.secret}"
    )
assert results[-1].secret == b"pw!"
assert all(0.3 < r.collisions / r.expected_collisions < 3 for r in results[-2:])

ax = plot_collisions(results)
ax.axvline(2**12, ls=":", color="#94a3b8", label="2^(n/2) = 4096")
ax.set_title("Birthday collisions in a 24-bit block cipher")
ax.legend()
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# How many 64-bit blocks, and how many gigabytes, give one expected
# collision? How often must a TLS connection using a 64-bit cipher rekey to
# keep the probability of any collision below :math:`2^{-20}`?
#
# A worked solution is in :doc:`/exercises/symmetric`.
