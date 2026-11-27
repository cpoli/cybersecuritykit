r"""
Dictionary attacks with mangling rules (Klein, 1990)
====================================================

Daniel Klein ran a dictionary against about 15,000 real password entries, and
then the same dictionary transformed by simple rules: capitalized, reversed,
doubled, with letters swapped for digits or a digit appended. The rules
multiplied the dictionary by a small factor and recovered roughly a quarter of
the accounts. Ordering the guesses rule by rule, cheapest first, keeps the
attack's success curve

.. math::

   F(g) = \frac{\#\{\text{accounts cracked within } g \text{ guesses}\}}{N}

as steep as possible. Compare the bare dictionary with the mangled one on a
synthetic, salted file.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.auth.visualizers import plot_crack_curve

auth = csk.auth

# %%
# Mangling a dictionary
# ---------------------
# Each rule maps a word to one or more guesses; repeats are dropped.

print(auth.mangle(["kabo"], auth.RULES))
assert "Kabo" in auth.mangle(["kabo"], ["capitalize"])

# %%
# Bare words against mangled words
# --------------------------------
# Users decorate their base words, so the bare dictionary stalls early while
# the mangled one keeps finding passwords.

corpus = auth.synthetic_corpus(300, vocabulary_size=200, seed=1990)
file = auth.password_file(
    {f"user{i:03d}": p for i, p in enumerate(corpus)}, salt_bits=12, seed=1990
)
words = auth.synthetic_vocabulary(200)
results = {
    "dictionary": auth.dictionary_attack(file, words, ["identity"]),
    "with mangling rules": auth.dictionary_attack(file, words),
}
for name, result in results.items():
    print(f"{name}: {result.fraction:.1%} cracked with {result.guesses} guesses")
bare, mangled = results.values()
assert mangled.fraction > bare.fraction + 0.1

ax = plot_crack_curve(results)
ax.set_title("Klein's rules against a synthetic file")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Run each rule on its own after ``identity`` and rank the rules by the number of
# new passwords per extra guess. Which rule would you try first?
#
# A worked solution is in :doc:`/exercises/auth`.
