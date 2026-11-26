r"""
The reference monitor (Anderson, 1972)
======================================

Anderson's planning study for the US Air Force asked that every reference
from a subject to an object pass through one *reference validation
mechanism*. That mechanism must be tamper-proof, always invoked, and small
enough to verify. The middle requirement is complete mediation. On a trace
of requests :math:`q_1, \dots, q_n` the monitor is complete when

.. math::

   \text{bypassed} = \#\{\, i : \operatorname{path}(q_i) \notin M \,\} = 0,

where :math:`M` is the set of paths the monitor sits on.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.access.visualizers import plot_decisions

access = csk.access

# %%
# A payroll system
# ----------------
# Bob may read the payroll and Alice may write it. Every request below
# arrives as a system call, so the monitor sees all of them.

matrix = access.access_matrix(
    {("bob", "payroll"): {"read"}, ("alice", "payroll"): {"read", "write"}}
)
trace = [
    access.AccessRequest("bob", "payroll", "read"),
    access.AccessRequest("bob", "payroll", "write"),
    access.AccessRequest("alice", "payroll", "write"),
]
mediated = access.reference_monitor(matrix, trace)
print(mediated.decisions, "bypassed:", mediated.bypassed)
assert mediated.decisions == (True, False, True)
assert len(mediated.audit) == 3 and mediated.bypassed == 0

# %%
# A path the monitor does not see
# -------------------------------
# A device driver writes to memory by direct memory access (DMA), which does
# not go through the system call layer. Bob's forbidden write now succeeds
# and leaves nothing in the audit trail.

leaky = [*trace, access.AccessRequest("bob", "payroll", "write", path="dma")]
result = access.reference_monitor(matrix, leaky)
print(result.decisions, "bypassed:", result.bypassed, "violations:", result.violations)
assert result.decisions[-1] and result.bypassed == 1 and result.violations == 1
assert len(result.audit) == 3

# %%
# Mediating DMA as well closes the gap.

closed = access.reference_monitor(matrix, leaky, mediated=("syscall", "dma"))
assert closed.decisions[-1] is False and closed.bypassed == 0

labels = [f"{q.subject} {q.right} via {q.path}" for q in leaky]
ax = plot_decisions(result.decisions, labels, title="DMA bypasses the monitor")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Add a request in which Alice reads the payroll over DMA. Is it a
# violation? Explain why ``bypassed`` and ``violations`` count different
# things.
#
# A worked solution is in :doc:`/exercises/access`.
