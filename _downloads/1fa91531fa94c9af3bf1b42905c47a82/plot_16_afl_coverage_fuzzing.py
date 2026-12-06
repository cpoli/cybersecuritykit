r"""
AFL's coverage-guided fuzzing (Zalewski, 2013)
==============================================

Michał Zalewski's american fuzzy lop instruments the program to record which
control-flow edges each input takes. An input that reaches a new edge joins
the corpus, and mutations of corpus entries drive the search. A magic value
that random fuzzing must guess whole is then learned one byte at a time:

.. math::

   \mathbb{E}[\text{executions}] \approx k \cdot 256 \cdot m
   \quad\text{instead of}\quad 256^k,

for :math:`k` magic bytes and :math:`m` mutations per useful byte guess. The
toy fuzzer flips bits and inserts, deletes or replaces bytes, as AFL's
deterministic and havoc stages do.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.software.visualizers import plot_coverage

sw = csk.software
target = sw.magic_target(b"CSK!")

# %%
# The corpus spells the magic
# ---------------------------
# Each corpus entry matched one more byte of ``CSK!`` than the one before it.

guided = sw.coverage_fuzz(target, trials=20000, seed=1)
print(f"crash after {guided.first_crash_at} executions: {guided.first_crash!r}")
print("corpus:", guided.corpus)
assert guided.first_crash is not None and guided.first_crash.startswith(b"CSK!")

# %%
# Blind fuzzing stays at the first check
# --------------------------------------
# The same budget of random inputs never gets past the first byte or two.

blind = sw.random_fuzz(target, trials=guided.executions, max_length=64, seed=1)
print(f"random: {blind.crashes} crashes, {blind.coverage_history[-1]} edges")
assert blind.crashes == 0
assert guided.coverage_history[-1] > blind.coverage_history[-1]

ax = plot_coverage({"coverage-guided": guided, "random": blind})
ax.set_title("AFL-style fuzzing against a magic-string parser")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Repeat the guided campaign for magic strings of 1 to 4 bytes and plot the
# executions to the first crash. Is the growth closer to linear or to
# :math:`256^k`?
#
# A worked solution is in :doc:`/exercises/software`.
