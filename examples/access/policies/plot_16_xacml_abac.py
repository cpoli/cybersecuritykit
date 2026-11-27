r"""
XACML and attribute-based access control (OASIS, 2003)
======================================================

XACML 1.0, an OASIS standard of February 2003, decides each request from
attributes of the subject, the resource, the action and the environment.
A rule has a target, a set of attribute tests, and an effect, Permit or
Deny. When rules disagree a combining algorithm settles it. Under
deny-overrides,

.. math::

   \text{decision} =
   \begin{cases}
   \text{Deny} & \text{if any matching rule denies,}\\
   \text{Permit} & \text{else if any matching rule permits,}\\
   \text{NotApplicable} & \text{otherwise.}
   \end{cases}

NIST SP 800-162 (2014) later gave the approach its name, ABAC.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.access.visualizers import plot_decisions

access = csk.access

# %%
# A ward policy
# -------------
# Doctors may read records of their own ward, and nobody may read records
# outside working hours.

C = access.abac_condition
rules = [
    access.abac_rule(
        "Permit",
        [
            C("subject.role", "==", "doctor"),
            C("subject.ward", "==", "cardio"),
            C("resource.ward", "==", "cardio"),
            C("action", "==", "read"),
        ],
    ),
    access.abac_rule("Deny", [C("environment.hour", "<=", 7)]),
]
deny = access.abac_policy(rules, "deny-overrides")
request = {
    "subject.role": "doctor",
    "subject.ward": "cardio",
    "resource.ward": "cardio",
    "action": "read",
    "environment.hour": 10,
}
print(access.abac_decide(deny, request))
assert access.abac_decide(deny, request).decision == "Permit"
assert access.abac_decide(deny, {**request, "environment.hour": 3}).decision == "Deny"
assert access.abac_decide(deny, {**request, "resource.ward": "neuro"}).decision == "NotApplicable"

# %%
# Combining algorithms
# --------------------
# The same rules give a different answer at 3 a.m. under each algorithm.

night = {**request, "environment.hour": 3}
results = {
    name: access.abac_decide(access.abac_policy(rules, name), night).decision
    for name in ["deny-overrides", "permit-overrides", "first-applicable"]
}
print(results)
assert results == {
    "deny-overrides": "Deny",
    "permit-overrides": "Permit",
    "first-applicable": "Permit",
}

ax = plot_decisions(
    [d == "Permit" for d in results.values()], list(results), title="request at 3 a.m."
)
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Reorder the rules so that first-applicable agrees with deny-overrides on
# every request. Is there a request on which the two still differ?
#
# A worked solution is in :doc:`/exercises/access`.
