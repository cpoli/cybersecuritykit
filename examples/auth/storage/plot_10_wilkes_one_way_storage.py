r"""
One-way password storage (Wilkes, 1968)
=======================================

The first time-sharing systems kept passwords in a file the system read at
every login, and a single mistake could print that file for everyone. Maurice
Wilkes described the remedy Roger Needham had built into the Cambridge
Titan system: store only a one-way function of each password,

.. math::

   \text{stored}(u) = H(p_u), \qquad \text{accept } p \iff H(p) = \text{stored}(u),

so the login check still works but a stolen file no longer lists the
passwords. It also leaves two leaks: equal passwords have equal entries, and
anyone can hash a dictionary and compare. Build an unsalted one-way file,
log in against it, and measure both leaks.
"""

# %%
from collections import Counter

import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.auth.visualizers import plot_crack_curve

auth = csk.auth

# %%
# Logging in against digests
# --------------------------
# The file holds 32-byte digests only. The right password hashes to the stored
# value; any other does not.

corpus = auth.synthetic_corpus(150, vocabulary_size=200, seed=1968)
users = {f"user{i:03d}": password for i, password in enumerate(corpus)}
file = auth.password_file(users)
print(file.records[0].user, file.records[0].digest.hex()[:24], "...")
assert auth.verify_password(file, "user000", users["user000"])
assert not auth.verify_password(file, "user000", users["user000"] + "x")
assert not auth.verify_password(file, "nobody", users["user000"])

# %%
# Equal passwords show through
# ----------------------------
# Without salt, two users who chose the same password have the same digest, so
# the file reveals who shares a password without revealing what it is.

shared = Counter(record.digest for record in file.records)
clusters = sorted((n for n in shared.values() if n > 1), reverse=True)
print(
    f"{len(shared)} distinct digests for {len(file.records)} users; largest groups {clusters[:5]}"
)
assert len(shared) < len(file.records)

# %%
# One pass over a dictionary
# --------------------------
# One-wayness stops reading the file, not guessing. Hashing a dictionary once
# and looking each digest up cracks every user whose password is in it, and
# the decorated words take a mangled dictionary.

words = auth.synthetic_vocabulary(200)
results = {
    "dictionary": auth.precomputed_attack(file, words),
    "mangled dictionary": auth.precomputed_attack(file, auth.mangle(words, auth.RULES)),
}
for name, result in results.items():
    print(f"{name}: {result.fraction:.1%} cracked with {result.hashes} hashes")
bare, mangled = results.values()
assert 0 < bare.fraction < mangled.fraction

ax = plot_crack_curve(results)
ax.set_title("Guessing against an unsalted one-way file")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# A file has :math:`N` users who each pick one of :math:`V` equally likely
# passwords. How many distinct digests do you expect, and how does that number
# tell an attacker whether the users choose from a small set?
#
# A worked solution is in :doc:`/exercises/auth`.
