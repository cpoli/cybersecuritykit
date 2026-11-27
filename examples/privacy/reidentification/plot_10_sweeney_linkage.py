r"""
Linkage on ZIP code, sex and birth date (Sweeney, 1997-2000)
============================================================

Removing names does not anonymize a table. Latanya Sweeney bought the
Cambridge, Massachusetts voter roll for twenty dollars and joined it to a
"de-identified" state hospital release on the three fields they shared:
five-digit ZIP code, sex and date of birth. The governor's medical record
came out by name. She later estimated that 87% of the US population is unique
on that triple. The risk of a quasi-identifier :math:`Q` is the share of
people alone in their class,

.. math::

   u(Q) = \frac{|\{x : |\{y : Q(y) = Q(x)\}| = 1\}|}{n},

and every unique person who also appears on a named list is re-identified.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.privacy.visualizers import plot_class_sizes

privacy = csk.privacy

# %%
# How unique is a synthetic town
# ------------------------------
# A synthetic population of 1,000 people spread over six invented ZIP codes.
# ZIP code and sex alone hide everyone; adding the full birth date isolates
# almost everybody.

people = privacy.synthetic_population(1000, seed=1997)
for quasi in (["zip_code", "sex"], ["zip_code", "sex", "age"], ["zip_code", "sex", "birth_date"]):
    u = privacy.uniqueness(people, quasi)
    print(f"{' + '.join(quasi)}: {u.unique} of {u.total} unique ({u.fraction:.0%})")
coarse = privacy.uniqueness(people, ["zip_code", "sex"])
full = privacy.uniqueness(people)
assert coarse.unique == 0
assert full.fraction > 0.8

# %%
# The join
# --------
# The hospital releases every record with the name removed; the voter roll
# lists a random half of the town by name. Each released record whose triple
# matches exactly one voter is linked, and almost every link is correct.

voters = people[::2]
result = privacy.linkage_attack(people, voters)
print(f"{result.linked} of {result.released} records linked, {result.correct} correctly")
print("first links:", result.links[:3])
assert result.correct > 0.4 * len(people)
assert result.correct / result.linked > 0.9

ax = plot_class_sizes(full)
ax.set_title(f"ZIP, sex and birth date: {full.fraction:.0%} unique")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Replace the birth date by the birth year (the ``age`` field). How many
# records can the attacker still link correctly, and why do some links now
# name the wrong person?
#
# A worked solution is in :doc:`/exercises/privacy`.
