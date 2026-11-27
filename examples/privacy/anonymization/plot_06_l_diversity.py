r"""
l-diversity against the homogeneity attack (Machanavajjhala et al., 2006)
=========================================================================

k-anonymity hides *who* a record belongs to, but not *what* it says. Ashwin
Machanavajjhala, Johannes Gehrke, Daniel Kifer and Muthuramakrishnan
Venkitasubramaniam pointed out two leaks. In the *homogeneity attack*, the
attacker finds the target's equivalence class and every record in it has
the same diagnosis. In the *background-knowledge attack*, the attacker rules
out some diagnoses and the rest of the class is homogeneous. They asked each
class to hold at least :math:`l` well-represented sensitive values. The
simplest version counts distinct values; the entropy version asks

.. math::

   -\sum_{s} p(c, s) \ln p(c, s) \;\ge\; \ln l
   \quad \text{for every class } c,

where :math:`p(c, s)` is the share of class :math:`c` with value :math:`s`.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.privacy.visualizers import plot_equivalence_classes

privacy = csk.privacy

# %%
# A 3-anonymous release that leaks
# --------------------------------
# A synthetic clinic in flu season: five patients in eight have flu. The
# minimal 3-anonymous release keeps ZIP code and sex, and three of its
# classes are all flu.

season = ("flu",) * 5 + ("asthma", "heart disease", "hypertension")
people = privacy.synthetic_population(60, seed=2001, conditions=season)
table = privacy.k_anonymize(people, 3)
classes = privacy.equivalence_classes(table)
homogeneous = [c for c in classes if len(set(c.conditions)) == 1]
print(f"levels {table.levels}: {len(classes)} classes, {len(homogeneous)} homogeneous")
assert privacy.k_anonymity(table) >= 3
assert privacy.l_diversity(table) == 1
assert len(homogeneous) == 3

# %%
# The homogeneity attack
# ----------------------
# The attacker knows a neighbour's ZIP code and sex, and nothing else. For
# every patient in a homogeneous class, that is enough to read off the
# diagnosis with certainty.

exposed = [p for p in people if privacy.homogeneity_attack(table, p).disclosed is not None]
print(f"{len(exposed)} of {len(people)} patients have their diagnosis disclosed")
assert len(exposed) == sum(len(c.conditions) for c in homogeneous)
assert all(privacy.homogeneity_attack(table, p).disclosed == p.condition for p in exposed)

# %%
# Asking for 2-diversity
# ----------------------
# Requiring two distinct diagnoses per class merges the sexes. No class is
# homogeneous any more, but flu still dominates: the attacker's best guess is
# right with high confidence, and background knowledge ruling out the rare
# diagnoses still discloses it. Distinct l-diversity is the weakest of the
# paper's variants; its entropy measure exposes the skew.

diverse = privacy.k_anonymize(people, 3, l=2)
target = privacy.homogeneity_attack(diverse, exposed[0])
print(f"levels {diverse.levels}: l = {privacy.l_diversity(diverse)}")
print(f"entropy l = {privacy.entropy_l_diversity(diverse):.2f}")
print(f"attack on {exposed[0].name}: {target.conditions}, confidence {target.confidence:.2f}")
assert privacy.l_diversity(diverse) >= 2
assert target.disclosed is None
assert privacy.entropy_l_diversity(diverse) < 2
rare = ("asthma", "heart disease", "hypertension")
background = privacy.homogeneity_attack(diverse, exposed[0], exclude=rare)
assert background.disclosed == "flu"

fig, (left, right) = plt.subplots(1, 2, figsize=(10, 4), sharey=True)
plot_equivalence_classes(classes, ax=left)
left.set_title(f"3-anonymous, {len(homogeneous)} homogeneous classes (red)")
plot_equivalence_classes(privacy.equivalence_classes(diverse), ax=right)
right.set_title("3-anonymous and 2-diverse")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Find the minimal 3-anonymous release that is 3-diverse. What are its
# levels and its entropy :math:`l`, and is it entropy 2-diverse?
#
# A worked solution is in :doc:`/exercises/privacy`.
