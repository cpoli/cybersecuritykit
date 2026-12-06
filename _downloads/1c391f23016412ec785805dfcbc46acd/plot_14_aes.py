r"""
The Advanced Encryption Standard (Daemen and Rijmen, 2001)
==========================================================

NIST's open competition for a DES successor ended in 2001 with Rijndael, by
Joan Daemen and Vincent Rijmen, as FIPS 197. It is a substitution-permutation
network on a :math:`4 \times 4` byte state: SubBytes inverts in
:math:`\mathrm{GF}(2^8)` and applies an affine map, ShiftRows and MixColumns
spread bytes so that two rounds already involve every input byte, and the
*wide trail* design bounds every differential and linear trail. The S-box is

.. math::

   S(x) = A\,x^{-1} \oplus \mathtt{0x63}.

Check FIPS 197's vectors for all three key sizes and measure diffusion by
round.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

sym = csk.symmetric

# %%
# FIPS 197 vectors
# ----------------
# Appendix C encrypts ``00112233...ff`` under 128-, 192- and 256-bit keys.

plain = bytes.fromhex("00112233445566778899aabbccddeeff")
vectors = {
    16: "69c4e0d86a7b0430d8cdb78070b4c55a",
    24: "dda97ca4864cdfe06eaf70a0ec0d7191",
    32: "8ea2b7ca516745bfeafc49904b496089",
}
for size, expected in vectors.items():
    key = bytes(range(size))
    assert sym.aes_encrypt(plain, key).hex() == expected
    assert sym.aes_decrypt(bytes.fromhex(expected), key) == plain
assert sym.AES_SBOX[0x00] == 0x63 and sym.AES_SBOX[0x53] == 0xED

# %%
# Diffusion by round
# ------------------
# After one round a flipped bit touches one column; after two, the whole
# state, so about 64 of the 128 output bits flip.

key = bytes(range(16))


def encrypt(block, rounds):
    data = sym.aes_encrypt(block.to_bytes(16, "big"), key, rounds=rounds)
    return int.from_bytes(data, "big")


rounds = [1, 2, 3, 4]
means = []
for r in rounds:
    result = sym.avalanche(lambda p, r=r: encrypt(p, r), 128, samples=8, seed=2026)
    means.append(result.mean_flipped)
print([round(m, 1) for m in means])
assert means[0] < 30 and abs(means[2] - 64) < 4

fig, ax = plt.subplots()
ax.plot(rounds, means, "o-", color="#2563eb", label="AES-128")
ax.axhline(64, ls="--", color="#94a3b8", label="ideal: 64 bits")
ax.set_xticks(rounds)
ax.set_xlabel("rounds")
ax.set_ylabel("output bits flipped by one input bit")
ax.set_title("Avalanche in reduced-round AES")
ax.legend()
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Show that the AES key schedule is invertible: from the last round key alone
# rebuild the master key, and check your answer with
# :func:`~cybersecuritykit.symmetric.systems.aes.aes_master_key`.
#
# A worked solution is in :doc:`/exercises/symmetric`.
