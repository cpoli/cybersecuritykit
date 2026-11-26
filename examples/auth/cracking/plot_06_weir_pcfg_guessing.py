r"""
Probabilistic context-free grammars (Weir et al., 2009)
=======================================================

Mangling rules are written by hand. Matt Weir and colleagues learned them
from data instead: a password such as ``Kabo42!`` splits into runs of letters,
digits and symbols, its *base structure* :math:`L_4 D_2 S_1`, and a grammar
trained on a corpus assigns

.. math::

   P(\texttt{kabo42!}) = P(L_4 D_2 S_1)\, P(\texttt{kabo} \mid L_4)\,
   P(\texttt{42} \mid D_2)\, P(\texttt{!} \mid S_1).

Guessing in decreasing probability with a priority queue cracked far more of
a test set than John the Ripper's rules. Train a grammar on one synthetic
corpus and attack a file drawn from the same model.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.auth.visualizers import plot_crack_curve

auth = csk.auth

# %%
# Training the grammar
# --------------------
# The training corpus and the target file come from the same seeded model of
# user choice but with different seeds, as a leaked list and a new site would.

print(auth.segment("Kabo42!"))
training = auth.synthetic_corpus(2000, vocabulary_size=150, seed=2009)
model = auth.train_pcfg(training)
print("most likely structures:", model.structures[:3])
first = auth.pcfg_guesses(model, limit=5)
print(list(zip(first.guesses, (round(p, 4) for p in first.probabilities), strict=True)))
assert list(first.probabilities) == sorted(first.probabilities, reverse=True)

# %%
# Grammar against dictionary
# --------------------------
# Give both attacks the same budget. The grammar spends it on whole likely
# passwords; the mangled dictionary spends it on words and one-rule variants.

target = auth.synthetic_corpus(300, vocabulary_size=150, seed=1)
file = auth.password_file({f"user{i:03d}": p for i, p in enumerate(target)}, salt_bits=12)
budget = 3000
guesses = auth.pcfg_guesses(model, limit=budget).guesses
results = {
    "mangled dictionary": auth.guessing_attack(
        file, auth.mangle(auth.synthetic_vocabulary(150), auth.RULES), max_guesses=budget
    ),
    "PCFG": auth.guessing_attack(file, guesses),
}
for name, result in results.items():
    print(f"{name}: {result.fraction:.1%} cracked")
dictionary, pcfg = results.values()
assert pcfg.fraction > dictionary.fraction

ax = plot_crack_curve(results)
ax.set_title(f"PCFG and mangled dictionary, {budget} guesses")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Train the grammar on 200, 2,000 and 20,000 synthetic passwords and plot the
# fraction cracked within 3,000 guesses. Why does more training data help less
# and less?
#
# A worked solution is in :doc:`/exercises/auth`.
