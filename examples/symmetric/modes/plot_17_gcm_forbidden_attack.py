r"""
Joux's forbidden attack on GCM nonce reuse (Joux, 2006)
=======================================================

Galois/Counter Mode authenticates with GHASH, a polynomial in the hash key
:math:`H = E_K(0^{128})` over :math:`\mathrm{GF}(2^{128})`. For a one-block
ciphertext :math:`C` with no associated data,

.. math::

   T = C H^2 \oplus L H \oplus E_K(J_0),

where :math:`L` encodes the lengths. Antoine Joux observed, in comments to
NIST, that two messages under the same nonce share :math:`E_K(J_0)`, so
adding the two tags cancels it and leaves a polynomial in :math:`H` whose
root is the hash key. With :math:`H` the attacker forges tags for any
ciphertext under that nonce. Check the McGrew-Viega vectors, then forge.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

sym = csk.symmetric

# %%
# Published vectors
# -----------------
# Test cases 1 and 2 of McGrew and Viega's GCM specification.

zero = bytes(16)
assert sym.gcm_encrypt(zero, bytes(12), b"").tag.hex() == "58e2fccefa7e3061367f1d57a4e7455a"
tc2 = sym.gcm_encrypt(zero, bytes(12), bytes(16))
assert tc2.ciphertext.hex() == "0388dace60b6a392f328c2b971b2fe78"
assert tc2.tag.hex() == "ab6e47d42cec13bdf53a67b21257bddf"

# %%
# Two messages, one nonce
# -----------------------
# A sender that repeats a nonce leaks the keystream and the hash key.

key = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
nonce = bytes.fromhex("cafebabefacedbaddecaf888")
m1 = sym.gcm_encrypt(key, nonce, b"pay alice 10 EUR", b"hdr")
m2 = sym.gcm_encrypt(key, nonce, b"pay bob 20 EUR!!", b"hdr")
wanted = b"pay eve 9999 EUR"
forged = bytes(
    x ^ y ^ z for x, y, z in zip(m1.ciphertext, b"pay alice 10 EUR", wanted, strict=True)
)
forgery = sym.gcm_forbidden_attack(m1.ciphertext, m1.tag, m2.ciphertext, m2.tag, forged, aad=b"hdr")
assert forgery.hash_key == sym.aes_encrypt(zero, key)
assert sym.gcm_decrypt(key, nonce, forgery.ciphertext, forgery.tag, b"hdr") == wanted
print("forged message accepted:", wanted)

# %%
# Without reuse the attack fails
# ------------------------------
# Under distinct nonces the masks differ, the recovered "key" is wrong, and
# every forgery is rejected.

accepted = {"same nonce": 0, "distinct nonces": 0}
trials = 20
for i in range(trials):
    n2 = nonce if i % 2 == 0 else bytes([i]) * 12
    a = sym.gcm_encrypt(key, nonce, bytes([i]) * 16)
    b = sym.gcm_encrypt(key, n2, bytes([i + 100]) * 16)
    f = sym.gcm_forbidden_attack(a.ciphertext, a.tag, b.ciphertext, b.tag, bytes(16))
    try:
        sym.gcm_decrypt(key, nonce, f.ciphertext, f.tag)
    except ValueError:
        continue
    accepted["same nonce" if n2 == nonce else "distinct nonces"] += 1
print(accepted)
assert accepted == {"same nonce": trials // 2, "distinct nonces": 0}

fig, ax = plt.subplots()
ax.bar(list(accepted), list(accepted.values()), color=["#dc2626", "#2563eb"])
ax.set_ylabel(f"forgeries accepted (of {trials // 2})")
ax.set_title("GCM forgeries after nonce reuse")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Write :math:`T_1 \oplus T_2` for two one-block messages under one nonce and
# show that it is a polynomial of degree 2 in :math:`H`. How many candidate
# hash keys can it have, and how does a third message narrow them?
#
# A worked solution is in :doc:`/exercises/symmetric`.
