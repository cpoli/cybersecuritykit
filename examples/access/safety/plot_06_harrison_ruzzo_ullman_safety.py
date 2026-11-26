r"""
The safety problem (Harrison, Ruzzo and Ullman, 1976)
=====================================================

Harrison, Ruzzo and Ullman modelled a protection system as an access matrix
plus a finite set of commands. Each command is a list of conditions
:math:`r \in A[s, o]` followed by primitive operations: enter, delete,
create and destroy. The system is *safe* for a right :math:`r` if no
sequence of commands can enter :math:`r` into a cell that did not already
hold it:

.. math::

   \text{safe}(r) \iff \neg\exists\, A_0 \vdash^{*} A_n,\ (s, o) :
   r \in A_n[s, o] \setminus A_0[s, o].

They proved that safety is undecidable in general. Their proof encodes any
Turing machine as a protection system that leaks the halting state exactly
when the machine halts.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.access.visualizers import plot_safety_growth

access = csk.access

# %%
# Owners who share
# ----------------
# Any subject may create a file it then owns, and an owner may confer read
# on its file to anyone.

create = access.hru_command(
    "create_file", ("p", "f"), [], [("create_object", "f"), ("enter", "own", "p", "f")]
)
confer = access.hru_command(
    "confer_read", ("o", "q", "f"), [("own", "o", "f")], [("enter", "read", "q", "f")]
)
system = access.hru_system(access.access_matrix({}, subjects=["alice", "bob"]), [create, confer])

leak = access.hru_safety(system, "read", max_depth=3, max_creates=1)
print([(step.command, step.arguments) for step in leak.witness])
assert leak.leaked and [step.command for step in leak.witness] == ["create_file", "confer_read"]

# %%
# No command enters write, so the system is safe for write. The search
# proves it only within its bounds, and the number of states it visits grows
# quickly with the depth.

growth = [access.hru_safety(system, "write", max_depth=d, max_creates=2) for d in range(1, 6)]
for result in growth:
    print(f"depth {result.depth}: {result.states} states, exhausted={result.exhausted}")
assert not any(r.leaked for r in growth)
assert [r.states for r in growth] == sorted(r.states for r in growth)

# %%
# A Turing machine as a protection system
# ---------------------------------------
# This machine moves right over 1s and halts on the first 0. HRU's encoding
# makes each tape cell a subject and each transition a command, so asking
# whether the right ``H`` leaks is asking whether the machine halts.

machine = {("A", "1"): ("A", "1", "R"), ("A", "0"): ("H", "1", "R")}
encoded = access.turing_machine_hru(machine, "A", "H", ["1", "1", "0"])
halts = access.hru_safety(encoded, "H", max_depth=5, max_creates=1)
print([step.command for step in halts.witness])
assert halts.leaked and len(halts.witness) == 3

ax = plot_safety_growth(growth)
ax.set_title("bounded safety search for write")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Replace the transition on 0 with ``("A", "0"): ("A", "0", "R")``, so the
# machine never halts. What does ``hru_safety`` return for ``H`` with
# ``max_creates=3``? Why does ``exhausted=True`` prove safety only within
# the creation bound?
#
# A worked solution is in :doc:`/exercises/access`.
