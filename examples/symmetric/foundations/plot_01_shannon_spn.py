r"""
Confusion and diffusion (Shannon, 1949)
=======================================

Claude Shannon asked what a secure cipher must do to the statistics of its
plaintext, and answered with two words. *Confusion* makes the relation between
key and ciphertext complicated; *diffusion* spreads every plaintext bit over
the whole ciphertext. A substitution-permutation network alternates the two:
small S-boxes for confusion, a bit permutation for diffusion, and a key XOR in
between. After enough rounds each output bit flips with probability

.. math::

   \Pr[\Delta c_j = 1 \mid \Delta p = e_i] \approx \tfrac{1}{2}

for every input bit :math:`i`. Encrypt with Heys's 16-bit SPN, then watch the
avalanche grow round by round.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.symmetric.visualizers import plot_avalanche

sym = csk.symmetric

# %%
# One block through four rounds
# -----------------------------
# Four rounds use five 16-bit round keys; decryption runs the layers backwards
# with the inverse S-box.

keys = sym.spn_round_keys(4, seed=2026)
ciphertext = sym.spn_encrypt(0x26B7, keys)
print(f"0x26B7 -> 0x{ciphertext:04X}")
assert sym.spn_decrypt(ciphertext, keys) == 0x26B7

# %%
# Avalanche by round
# ------------------
# One round barely diffuses: a flipped input bit reaches only the four bits of
# its S-box. By four rounds about half of the 16 output bits flip.

results = {}
for rounds in (1, 2, 3, 4):
    round_keys = sym.spn_round_keys(rounds, seed=2026)
    results[rounds] = sym.avalanche(
        lambda block, k=round_keys: sym.spn_encrypt(block, k), 16, samples=300, seed=1
    )
    print(f"{rounds} rounds: {results[rounds].mean_flipped:.2f} of 16 bits flip")
assert results[1].mean_flipped < results[2].mean_flipped < results[4].mean_flipped
assert abs(results[4].mean_flipped - 8) < 1

fig, axes = plt.subplots(1, 2, figsize=(10, 4))
plot_avalanche(results[1], ax=axes[0])
plot_avalanche(results[4], ax=axes[1])
axes[0].set_title(f"1 round: {results[1].mean_flipped:.2f} bits flip")
axes[1].set_title(f"4 rounds: {results[4].mean_flipped:.2f} bits flip")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Replace the bit permutation by the identity (keep only S-boxes and key
# XORs). Explain why the avalanche then stays at the one-round level however
# many rounds you add.
#
# A worked solution is in :doc:`/exercises/symmetric`.
