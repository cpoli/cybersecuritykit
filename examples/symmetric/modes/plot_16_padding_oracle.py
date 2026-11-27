r"""
Vaudenay's padding oracle (Vaudenay, 2002)
==========================================

Serge Vaudenay showed that a CBC receiver which only says whether the PKCS #7
padding of a decrypted message is valid lets anyone decrypt. CBC decryption
is :math:`P_i = D_K(C_i) \oplus C_{i-1}`, so changing :math:`C_{i-1}` changes
:math:`P_i` predictably. Guess the last byte :math:`g` of the intermediate
value :math:`D_K(C_i)`; the padding is valid, ending in ``01``, exactly when

.. math::

   C'_{i-1}[15] = g \oplus \mathtt{0x01},

at most 256 queries per byte. Decrypt a message against a simulated
receiver that holds the key.
"""

# %%
import random

import matplotlib.pyplot as plt

import cybersecuritykit as csk

sym = csk.symmetric

# %%
# The oracle
# ----------
# The receiver decrypts and reports only whether the padding parses.

cipher = sym.aes_cipher(bytes.fromhex("000102030405060708090a0b0c0d0e0f"))
oracle = sym.make_padding_oracle(cipher)
iv = bytes(range(16, 32))
secret = b"session=alice.test; role=user"
ciphertext = sym.cbc_encrypt(cipher, iv, sym.pkcs7_pad(secret, 16))
assert oracle(iv, ciphertext)
assert not oracle(iv, ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]))

# %%
# The attack
# ----------
# Byte by byte, from the end of each block.

result = sym.padding_oracle_attack(oracle, iv, ciphertext, 16)
print(result.plaintext, f"in {result.queries} queries")
assert result.plaintext == secret
assert result.queries < 256 * len(ciphertext)

# %%
# The cost
# --------
# Each byte costs at most 256 queries and about 128 on average, whatever the
# message length.

rng = random.Random(2026)
lengths = [16, 32, 48, 64, 80]
per_byte = []
for n in lengths:
    message = rng.randbytes(n - 1)
    c = sym.cbc_encrypt(cipher, iv, sym.pkcs7_pad(message, 16))
    attack = sym.padding_oracle_attack(oracle, iv, c, 16)
    assert attack.plaintext == message
    per_byte.append(attack.queries / len(c))
print([round(q, 1) for q in per_byte])
assert all(q < 256 for q in per_byte)

fig, ax = plt.subplots()
ax.plot(lengths, per_byte, "o-", color="#2563eb", label="observed")
ax.axhline(128, ls="--", color="#94a3b8", label="expected: about 128")
ax.set_ylim(0, 256)
ax.set_xticks(lengths)
ax.set_xlabel("ciphertext length (bytes)")
ax.set_ylabel("oracle queries per byte")
ax.set_title("Decrypting CBC with a padding oracle")
ax.legend()
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Encrypt-then-MAC stops this attack. Explain why, and why MAC-then-encrypt,
# as in SSL 3.0 and early TLS, does not.
#
# A worked solution is in :doc:`/exercises/symmetric`.
