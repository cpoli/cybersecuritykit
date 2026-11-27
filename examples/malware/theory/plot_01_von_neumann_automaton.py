r"""
Self-reproducing automata (von Neumann, 1949)
=============================================

John von Neumann asked what a machine needs in order to build a copy of
itself. His answer has three parts and a tape: a universal constructor
:math:`A` that builds whatever a description describes, a copier :math:`B`
that duplicates the description, and a controller :math:`C` that runs both
and attaches the copy to the new body. Given its own description, the machine
reproduces:

.. math::

   (A + B + C) + \phi(A + B + C) \longrightarrow (A + B + C) + \phi(A + B + C).

The tape is used twice: it is interpreted to build the body, and it is copied
without being read. A change to the tape is inherited; damage to the body is
not. Every later program that copies itself relies on this split.

The automata here are tuples of part names. Nothing is built or run.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.malware.visualizers import plot_lineage

malware = csk.malware

# %%
# A machine with its own description
# ----------------------------------
# With :math:`\phi(A + B + C + D)` on the tape, every generation is the same.
# That includes the extra part :math:`D`, which plays no role in reproduction.

ancestor = malware.Automaton(body=("A", "B", "C", "D"), tape=("A", "B", "C", "D"))
lineage = malware.von_neumann_lineage(ancestor, 4)
assert lineage.fertile and len(lineage.generations) == 5
assert all(a == ancestor for a in lineage.generations)

# %%
# A mutation on the tape is inherited
# -----------------------------------
# Dropping :math:`D` from generation 1's tape removes it from every descendant.
# The line stays fertile because :math:`A`, :math:`B` and :math:`C` remain.

mutated = malware.von_neumann_lineage(ancestor, 4, mutations={1: ("A", "B", "C")})
print([a.body for a in mutated.generations])
assert mutated.fertile and mutated.generations[-1].body == ("A", "B", "C")

# %%
# Losing the copier ends the line
# -------------------------------
# A tape without :math:`B` builds a child that cannot copy anything, so the
# lineage stops one generation later.

broken = malware.von_neumann_lineage(ancestor, 4, mutations={1: ("A", "C")})
print(len(broken.generations), "generations, fertile:", broken.fertile)
assert not broken.fertile and broken.generations[-1].body == ("A", "C")

ax = plot_lineage(broken)
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Start from an ancestor whose body lacks :math:`D` but whose tape includes it.
# Which generation first contains :math:`D`? Why does the reverse change, with
# :math:`D` in the body but not on the tape, leave no trace in the children?
#
# A worked solution is in :doc:`/exercises/malware`.
