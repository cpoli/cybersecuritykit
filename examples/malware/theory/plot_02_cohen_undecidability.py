r"""
Virus detection is undecidable (Cohen, 1984)
============================================

Fred Cohen gave computer viruses their formal definition and proved that no
program can decide, for every program, whether it spreads. Suppose a detector
:math:`D` existed. Build the contrary program

.. math::

   P = \text{if } D(P) \text{ then halt else infect},

which spreads exactly when :math:`D` says it does not. Whatever :math:`D`
answers about :math:`P` is wrong. This is Turing's diagonal argument, and it is
why every real antivirus product either misses some viruses or flags some
harmless programs.

Programs here are tuples of instruction names read by a three-instruction
interpreter that only returns a verdict.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.malware.visualizers import plot_cohen_results

malware = csk.malware

# %%
# Detectors that look plausible
# -----------------------------
# Each candidate is a total function from programs to a verdict. On ordinary
# programs some of them are right.


def always(program):
    return True


def never(program):
    return False


def looks_for_infect(program):
    return "INFECT" in program.instructions


def first_instruction(program):
    return program.instructions[0] == "INFECT"


detectors = {
    "always": always,
    "never": never,
    "scan": looks_for_infect,
    "first": first_instruction,
}
plain = malware.ToyProgram(("INFECT",))
assert looks_for_infect(plain) == malware.would_infect(plain, looks_for_infect)

# %%
# The contrary program defeats every one
# --------------------------------------
# On :data:`~cybersecuritykit.malware.systems.cohen.CONTRARY_PROGRAM` each verdict is the
# opposite of what the program does.

results = {name: malware.cohen_contradiction(d) for name, d in detectors.items()}
for name, r in results.items():
    print(f"{name:>6}: says {r.verdict}, infects {r.infects}")
assert all(r.refuted for r in results.values())

ax = plot_cohen_results(results)
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Write a detector that returns ``True`` for every program containing
# ``IF_DETECTED_HALT`` and ``False`` otherwise. Before running it, predict what
# the contrary program does under it, then check with ``cohen_contradiction``.
#
# A worked solution is in :doc:`/exercises/malware`.
