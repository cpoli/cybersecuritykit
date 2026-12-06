r"""
A padding oracle against RSA (Bleichenbacher, 1998)
===================================================

SSL servers decrypted the client's RSA-encrypted premaster secret and
replied with a different error when the PKCS #1 v1.5 padding was wrong.
Daniel Bleichenbacher turned that one bit into a decryption oracle. RSA is
multiplicative, so the attacker sends :math:`c \cdot s^e`, which decrypts to
:math:`m s`; each "padding is valid" answer tells her that :math:`m s \bmod n`
starts with the bytes ``00 02``, and the possible values of :math:`m` shrink
to a single interval and then a single number.

Run the attack on a toy 128-bit key and watch the interval narrow.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.protocols.visualizers import plot_interval_narrowing

# %%
# The oracle
# ----------
# The server only says whether the padding is well formed; it never returns
# the plaintext.

keys = csk.protocols.rsa_keygen(128, seed=0)
ciphertext = csk.protocols.pkcs1_encrypt(keys.public, b"4711", seed=1)
assert csk.protocols.pkcs1_decrypt(keys.private, ciphertext) == b"4711"
queries = []


def oracle(c):
    queries.append(c)
    return csk.protocols.pkcs1_conforming(keys.private, c)


# %%
# The attack
# ----------
# A few thousand queries recover the message from the public key and the
# ciphertext alone. Against 2048-bit keys the 1998 attack needed about a
# million.

result = csk.protocols.bleichenbacher_attack(keys.public, ciphertext, oracle)
print(f"recovered {result.message!r} in {result.queries} queries, {result.iterations} rounds")
assert result.success and result.message == b"4711"
assert result.queries == len(queries)

fig, ax = plt.subplots(figsize=(7, 4))
plot_interval_narrowing(result, ax=ax)
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Encrypt the same message twice with different padding seeds. Do the
# ciphertexts differ? Does the attack still recover the message from either?
#
# A worked solution is in :doc:`/exercises/protocols`.
