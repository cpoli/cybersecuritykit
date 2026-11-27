r"""
A logic of belief for protocols (BAN logic, 1989)
=================================================

Michael Burrows, Martín Abadi and Roger Needham turned protocol analysis
into proof. A protocol is idealized into formulas such as "B sees
:math:`\{T, K_{ab}\}_{K_{bs}}`", the assumptions are written down, and a
handful of rules (message meaning, nonce verification, jurisdiction) derive
what each principal may believe. A goal that cannot be derived exposes a
missing assumption.

Analyse Bob's side of Needham-Schroeder, with and without Denning and
Sacco's timestamp, and find the gap without running a single attack.
"""

# %%
from collections import Counter

import matplotlib.pyplot as plt

import cybersecuritykit as csk

p = csk.protocols

# %%
# The unstamped ticket
# --------------------
# Bob trusts the server on session keys and shares ``Kbs`` with it. From
# ``{Kab}Kbs`` he concludes that the server *once said* the key, but nothing
# makes it fresh, so he never believes the server believes it now.

session = p.ban_key("A", "B", "Kab")
trust = [
    p.ban_believes("B", p.ban_key("B", "S", "Kbs")),
    p.ban_believes("B", p.ban_controls("S", session)),
]
goal = [p.ban_believes("B", session)]
unstamped = p.ban_analyze(trust + [p.ban_sees("B", p.ban_encrypted(session, "Kbs"))], goal)
print("goal achieved:", unstamped.achieved)
assert unstamped.achieved == (False,)

# %%
# With a fresh timestamp
# ----------------------
# Adding ``T`` to the ticket and the assumption that Bob believes ``T`` is
# fresh lets nonce verification fire, and jurisdiction then gives the goal.

stamped = p.ban_analyze(
    trust
    + [
        p.ban_believes("B", p.ban_fresh("T")),
        p.ban_sees("B", p.ban_encrypted(p.ban_and("T", session), "Kbs")),
    ],
    goal,
)
for formula in sorted(map(str, stamped.derived)):
    print(formula)
assert stamped.achieved == (True,)

kinds = ["sees", "believes"]
counts = {
    name: Counter(f.operator for f in result.derived)
    for name, result in [("no timestamp", unstamped), ("timestamp", stamped)]
}
fig, ax = plt.subplots(figsize=(7, 3.5))
for i, (name, count) in enumerate(counts.items()):
    ax.bar(
        [k + 0.4 * i for k in range(len(kinds))],
        [count[k] for k in kinds],
        width=0.4,
        label=name,
        color=["#94a3b8", "#2563eb"][i],
    )
ax.set_xticks([0.2, 1.2], kinds)
ax.set(ylabel="derived formulas", title="What BAN derives for Bob")
ax.legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Keep the timestamp in the ticket but drop the assumption that Bob believes
# ``T`` is fresh. Is the goal derived? Which real-world requirement does that
# assumption stand for?
#
# A worked solution is in :doc:`/exercises/protocols`.
