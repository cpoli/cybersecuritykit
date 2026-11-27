r"""
Modes of operation and the ECB penguin (FIPS 81, 1980)
======================================================

FIPS 81 standardized four ways to use DES on messages longer than a block.
Electronic codebook (ECB) encrypts each block on its own, so equal plaintext
blocks give equal ciphertext blocks. Cipher block chaining (CBC) hides that
by mixing in the previous ciphertext,

.. math::

   C_i = E_K(P_i \oplus C_{i-1}), \qquad C_0 = \mathrm{IV},

and CFB and OFB turn the cipher into a stream. Encrypt a simple picture with
AES in ECB and CBC: the ECB ciphertext still shows it, the "ECB penguin".
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.symmetric.visualizers import plot_block_pattern

sym = csk.symmetric

# %%
# FIPS 81 vectors
# ---------------
# Appendix B encrypts "Now is the time for all " under DES key
# ``0123456789abcdef``.

des = sym.des_cipher(0x0123456789ABCDEF)
plain = b"Now is the time for all "
assert sym.ecb_encrypt(des, plain).hex() == "3fa40e8a984d48156a271787ab8883f9893d51ec4b563b53"
iv = bytes.fromhex("1234567890abcdef")
assert sym.cbc_encrypt(des, iv, plain).hex() == "e5c7cdde872bf27c43e934008c389c0f683788499a7c05f6"

# %%
# A picture as blocks
# -------------------
# A 48 by 48 grid of 16-byte blocks: a dark disc with a light ring on a
# plain background. Each block is one "pixel" of 16 equal bytes.

width = 48
pixels = []
for y in range(width):
    for x in range(width):
        r2 = (x - 24) ** 2 + (y - 24) ** 2
        pixels.append(0x20 if r2 < 12**2 else 0xC0 if r2 < 18**2 else 0xFF)
image = b"".join(bytes([p]) * 16 for p in pixels)

cipher = sym.aes_cipher(bytes(range(16)))
ecb = sym.ecb_encrypt(cipher, image)
cbc = sym.cbc_encrypt(cipher, bytes(16), image)
assert sym.ecb_decrypt(cipher, ecb) == image and sym.cbc_decrypt(cipher, bytes(16), cbc) == image
print("repeated blocks: ECB", sym.repeated_blocks(ecb, 16), "CBC", sym.repeated_blocks(cbc, 16))
assert sym.repeated_blocks(ecb, 16) == width * width - 3
assert sym.repeated_blocks(cbc, 16) == 0

fig, axes = plt.subplots(1, 3, figsize=(10, 3.6))
for ax, data, name in zip(axes, (image, ecb, cbc), ("plaintext", "ECB", "CBC"), strict=True):
    plot_block_pattern(data, 16, width, ax=ax)
    ax.set_xlabel(name)
fig.suptitle("The same picture under ECB and CBC")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# A bit error in one CBC ciphertext block garbles how many plaintext blocks
# on decryption, and which bits of them? Answer for CFB and OFB as well, and
# check with :func:`~cybersecuritykit.symmetric.systems.modes.cbc_decrypt`.
#
# A worked solution is in :doc:`/exercises/symmetric`.
