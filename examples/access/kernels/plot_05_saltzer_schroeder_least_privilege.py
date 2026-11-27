r"""
Least privilege (Saltzer and Schroeder, 1975)
=============================================

Saltzer and Schroeder's survey of protection set out eight design
principles. Two of them can be measured on a protection state. *Least
privilege* says every program should run with the fewest rights its job
needs. *Fail-safe defaults* says access is refused unless it was granted.
For a matrix :math:`A` and a workload :math:`W`, the excess is

.. math::

   \text{excess} = \{(s, o, r) : r \in A[s, o]\} \setminus
   \{(s, o, r) : (s, o, r) \in W\}.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.access.visualizers import plot_access_matrix

access = csk.access

# %%
# A backup job with too much
# --------------------------
# The backup job was given read and write on every home directory, but it
# only reads them. The web server was given nothing on the logs it tries to
# append to.

matrix = access.access_matrix(
    {
        ("backup", "home/ann"): {"read", "write"},
        ("backup", "home/bob"): {"read", "write"},
        ("backup", "etc"): {"read", "write"},
        ("web", "site"): {"read"},
    }
)
workload = [
    access.AccessRequest("backup", "home/ann", "read"),
    access.AccessRequest("backup", "home/bob", "read"),
    access.AccessRequest("web", "site", "read"),
    access.AccessRequest("web", "logs", "append"),
]
audit = access.least_privilege_audit(matrix, workload)
print(f"{audit.granted} rights granted, {audit.used} used")
print("refused by default:", audit.denied)
assert (audit.granted, audit.used) == (7, 3)
assert audit.denied == (workload[-1],)

# %%
# The least matrix
# ----------------
# The smallest matrix that serves the workload grants exactly the requests.
# Auditing it leaves no excess.

least = access.least_privilege_matrix(workload)
tight = access.least_privilege_audit(least, workload)
assert tight.granted == tight.used == 4 and not tight.denied

ax = plot_access_matrix(audit.excess)
ax.set_title("excess privilege")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# The backup job also has to restore one file into ``home/ann`` once a
# month. Add that request to the workload and recompute the audit. Is the
# write on ``home/bob`` still excess?
#
# A worked solution is in :doc:`/exercises/access`.
