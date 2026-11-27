r"""
Salted password files (Morris and Thompson, 1979)
=================================================

Early Unix kept each password encrypted in a world-readable file. Robert
Morris and Ken Thompson saw that an attacker could hash a dictionary once and
compare the result with every entry, in every file. Their fix stored "the
12-bit random quantity (called the salt)" next to each entry and mixed it
into the hash, so a guess must be hashed again for every distinct salt:

.. math::

   \text{work} = (\text{guesses}) \times (\text{distinct salts}).

Crack a synthetic file twice, unsalted with one precomputed table and salted
with per-user guessing, and count the hashes each attack needs.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.auth.visualizers import plot_attack_cost

auth = csk.auth

# %%
# A synthetic password file
# -------------------------
# Two hundred users pick passwords from a seeded model of user choice; no real
# password list is involved. The attacker's dictionary is the model's
# vocabulary.

corpus = auth.synthetic_corpus(200, vocabulary_size=300, seed=1979)
users = {f"user{i:03d}": password for i, password in enumerate(corpus)}
words = auth.synthetic_vocabulary(300)
plain = auth.password_file(users, salt_bits=0)
salted = auth.password_file(users, salt_bits=12, seed=1979)
print(f"distinct salts: unsalted {plain.distinct_salts}, salted {salted.distinct_salts}")
assert plain.distinct_salts == 1 and salted.distinct_salts > 190

# %%
# One table against many
# ----------------------
# Without salt one pass over the dictionary serves every user. With salt the
# same dictionary must be hashed once per salt, for the same number of cracks.

results = {
    "unsalted, precomputed": auth.precomputed_attack(plain, words),
    "salted, per user": auth.guessing_attack(salted, words),
}
for name, result in results.items():
    print(f"{name}: {len(result.cracked)} cracked with {result.hashes} hashes")
precomputed, per_user = results.values()
assert precomputed.cracked == per_user.cracked
assert per_user.hashes > 100 * precomputed.hashes

ax = plot_attack_cost(results)
ax.set_title("Hashes to crack the same accounts")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# With a 12-bit salt and :math:`N` users, how many distinct salts do you expect
# for :math:`N = 200` and :math:`N = 10\,000`? At what point does the salt stop
# multiplying the attacker's work by :math:`N`?
#
# A worked solution is in :doc:`/exercises/auth`.
