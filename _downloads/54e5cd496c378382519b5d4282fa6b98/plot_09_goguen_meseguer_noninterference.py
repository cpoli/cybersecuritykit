r"""
Noninterference (Goguen and Meseguer, 1982)
===========================================

Access rules such as Bell-LaPadula say who may touch what, not what anyone
can learn. Goguen and Meseguer stated the goal directly. High does not
interfere with low if deleting (*purging*) every high command from any
input sequence leaves low's view unchanged:

.. math::

   \operatorname{obs}_{\text{low}}(\operatorname{run}(w)) =
   \operatorname{obs}_{\text{low}}(\operatorname{run}(\operatorname{purge}_{\text{high}}(w)))
   \quad\text{for every } w.

The check here enumerates every input sequence up to a length, so it proves
the property only up to that bound.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.access.visualizers import plot_decisions

access = csk.access

# %%
# Three versions of one system
# ----------------------------
# High and low each write a file and take or release a lock. Low sees the
# low file and whether its last lock attempt succeeded.
#
# - ``"none"``: high may write the low file.
# - ``"blp"``: Bell-LaPadula forbids that write, but the two users share one
#   lock.
# - ``"partitioned"``: each level also has its own lock.

results = {}
for policy in ("none", "blp", "partitioned"):
    machine = access.shared_file_machine(policy)
    results[policy] = access.noninterference(machine, access.SHARED_FILE_COMMANDS, 3, "low")
    r = results[policy]
    print(f"{policy:12} holds={r.holds!s:5} after {r.sequences} sequences:", r.counterexample)

# %%
# A write down
# ------------
# Without a policy, one high write changes what low sees.

assert results["none"].counterexample == (("high", "write"),)
assert results["none"].observed != results["none"].purged

# %%
# A covert channel
# ----------------
# Bell-LaPadula stops the write but not the lock. When high holds the lock,
# low's attempt to take it fails. Low reads one bit per attempt, and no
# access rule is broken.

assert results["blp"].counterexample == (("high", "lock"), ("low", "lock"))
assert (results["blp"].observed, results["blp"].purged) == (("", False), ("", True))

# %%
# Separate locks close the channel, at least for every sequence of up to
# three commands.

assert results["partitioned"].holds and results["partitioned"].counterexample is None

ax = plot_decisions(
    [r.holds for r in results.values()], list(results), title="noninterference up to 3 commands"
)
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Check the ``"partitioned"`` machine with high as the observer. Does low
# interfere with high? Explain why that is allowed under Bell-LaPadula.
#
# A worked solution is in :doc:`/exercises/access`.
