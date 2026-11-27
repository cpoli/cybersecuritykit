r"""
King's symbolic execution (King, 1976)
======================================

James C. King proposed running a program on symbols instead of numbers. Every
input byte becomes a variable :math:`x_i`, registers hold expressions over
them, and a branch on an expression :math:`e` splits execution in two, adding
:math:`e = 0` to one path condition and :math:`e \neq 0` to the other. A path
is feasible when its condition has a solution, and any solution is a test
input that drives the program down that path:

.. math::

   \mathrm{pc} = \bigwedge_j \bigl(e_j(x) \bowtie_j 0\bigr), \qquad
   \bowtie_j \in \{=, \neq\}.

The toy engine keeps expressions linear modulo :math:`2^{16}` and solves path
conditions by a small backtracking search over byte values.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

sw = csk.software

# %%
# Every path of a small program
# -----------------------------
# DART's example ``h(x, y)`` aborts when ``x != y`` and ``2x == x + 10``.
# Symbolic execution lists its three paths and one input for each.

paths = sw.symbolic_execute(sw.dart_target(), 2)
for path in paths:
    print(path.outcome, path.constraints, path.example)
assert [p.outcome for p in paths] == ["abort", "exit", "exit"]

# %%
# Every example input really follows its path
# -------------------------------------------
# Running the concrete VM on each solution gives the predicted outcome.

for path in paths:
    assert sw.run(sw.dart_target(), path.example).outcome == path.outcome
crash = next(p.example for p in paths if p.outcome == "abort")
print("crashing input:", list(crash))
assert crash[0] == 10 and crash[1] != 10

# %%
# Paths grow with branches, not with the input space
# --------------------------------------------------
# A parser that checks a magic string byte by byte has one path per matched
# prefix: :math:`k + 1` paths for :math:`k` bytes, while a blind search needs
# about :math:`256^k` inputs to hit the crash.

lengths = [1, 2, 3, 4]
counts = []
for k in lengths:
    found = sw.symbolic_execute(sw.magic_target(b"CSK!"[:k]), k)
    assert [p.example for p in found if p.outcome == "abort"] == [b"CSK!"[:k]]
    counts.append(len(found))
print("paths:", counts)
assert counts == [k + 1 for k in lengths]

fig, ax = plt.subplots()
ax.semilogy(lengths, counts, "o-", label="symbolic paths explored")
ax.semilogy(lengths, [256**k for k in lengths], "s--", label="random inputs per crash (mean)")
ax.set_xlabel("magic bytes k")
ax.set_ylabel("count")
ax.set_xticks(lengths)
ax.set_title("King's symbolic execution on a magic-string parser")
ax.legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Write a toy program that aborts when ``in[0] + in[1] == 300`` and find the
# crashing input with :func:`~cybersecuritykit.software.systems.symbolic.symbolic_execute`. How
# many byte pairs satisfy the condition?
#
# A worked solution is in :doc:`/exercises/software`.
