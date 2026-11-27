r"""
Clark-Wilson integrity (Clark and Wilson, 1987)
===============================================

Clark and Wilson argued that commercial integrity is not about levels. A
bank cares that money moves only through *well-formed transactions*, and
that no one person can both enter and approve a payment (*separation of
duty*). Constrained data items (CDIs) change only through transformation
procedures (TPs) certified to keep the state valid. A user may run a TP
only on the CDIs a triple allows:

.. math::

   \text{run}(u, t, D) \iff (t, d) \in \text{certified}\ \forall d \in D
   \ \wedge\ \exists (u, t, D') \in \text{authorized} : D \subseteq D'.

An integrity verification procedure (IVP) then checks the state. Here the
CDIs are ledger balances, and the IVP checks that the total is unchanged
and that no balance is negative.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.access.visualizers import plot_decisions

access = csk.access

# %%
# A certified ledger
# ------------------
# ``transfer`` is certified for the cash and payroll accounts. ``tamper``,
# which sets a balance directly, is certified for nothing.

policy = access.clark_wilson_policy(
    {"transfer": {"cash", "payroll"}, "tamper": set()},
    [("clerk", "transfer", {"cash", "payroll"})],
)
for user, tp in [("clerk", "transfer"), ("intern", "transfer"), ("clerk", "tamper")]:
    decision = access.clark_wilson_check(policy, user, tp, {"cash"})
    print(f"{user:7} {tp:9} {decision.reason}")
assert access.clark_wilson_check(policy, "intern", "transfer", {"cash"}).reason == "unauthorized"
assert access.clark_wilson_check(policy, "clerk", "tamper", {"cash"}).reason == "uncertified"

# %%
# Running the requests
# --------------------
# The clerk moves 30 and then tries to move 500, which would overdraw cash,
# so the procedure leaves the ledger unchanged. The intern's request and
# the tampering never run. The IVP passes after every step.

requests = [
    ("clerk", "transfer", ("cash", "payroll"), 30),
    ("clerk", "transfer", ("cash", "payroll"), 500),
    ("intern", "transfer", ("cash", "payroll"), 10),
    ("clerk", "tamper", ("cash",), 10_000),
]
run = access.clark_wilson_run(policy, {"cash": 100, "payroll": 0}, requests)
print(dict(run.state), run.valid)
assert dict(run.state) == {"cash": 70, "payroll": 30}
assert all(run.valid)
assert [d.allowed for d in run.log] == [True, True, False, False]

# %%
# A badly certified procedure
# ---------------------------
# If someone certifies ``tamper`` and authorizes the clerk to run it, the
# rules let the request through, and only the IVP catches the damage.
# Integrity comes from certification.

careless = access.clark_wilson_policy(
    {"transfer": {"cash", "payroll"}, "tamper": {"cash"}},
    [("clerk", "transfer", {"cash", "payroll"}), ("clerk", "tamper", {"cash"})],
)
broken = access.clark_wilson_run(careless, {"cash": 100, "payroll": 0}, requests)
print(dict(broken.state), broken.valid)
assert broken.valid == (True, True, True, False)

# %%
# Separation of duty
# ------------------
# Entering and approving an invoice should belong to different people. The
# check lists every user authorized for both.

payments = access.clark_wilson_policy(
    {"enter": {"invoice"}, "approve": {"invoice"}},
    [
        ("ann", "enter", {"invoice"}),
        ("bob", "approve", {"invoice"}),
        ("eve", "enter", {"invoice"}),
        ("eve", "approve", {"invoice"}),
    ],
)
assert access.separation_of_duty_violations(payments, ["enter", "approve"]) == ("eve",)

ax = plot_decisions(
    list(broken.valid), [f"{u} {t} {a}" for u, t, _, a in requests], title="IVP after each request"
)
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Run the careless policy again with the ``tamper`` amount set to 70. Does
# the IVP pass? What does that say about an IVP that checks only totals?
#
# A worked solution is in :doc:`/exercises/access`.
