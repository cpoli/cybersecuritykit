r"""
The tracker against query-set-size control (Denning, Denning and Schwartz, 1979)
================================================================================

A statistical database answers only aggregate queries, and to protect
individuals it refuses any query whose set :math:`C` is too small or too
large: it answers only when :math:`k \le |C| \le n - k`. Dorothy Denning,
Peter Denning and Mayer Schwartz showed that this restriction is almost
always useless. A *general tracker* is a formula :math:`T` with
:math:`2k \le |T| \le n - 2k`, and with it any refused query is the
combination of four permitted ones:

.. math::

   q(C) = q(C \lor T) + q(C \lor \lnot T) - q(T) - q(\lnot T).

Trackers are easy to find, so blocking small queries does not stop an
attacker from learning one person's salary.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

privacy = csk.privacy

# %%
# A toy payroll
# -------------
# Forty synthetic employees, each with a department and a salary. The
# database refuses any query set smaller than :math:`k = 5`.

people = privacy.synthetic_population(40, seed=1979)
salaries = {p.name: 30_000 + 1_000 * (p.age % 37) for p in people}
target = people[7]
k = 5


def salary(person):
    return float(salaries[person.name])


def is_target(person):
    return person.name == target.name


direct = privacy.restricted_query(people, is_target, k, salary)
print(f"direct query for {target.name}: {direct}")
assert direct is None

# %%
# Tracking the target
# -------------------
# "Is female" is a general tracker if both sexes have at least :math:`2k`
# members. Four permitted sums then give the refused one exactly.


def tracker(person):
    return person.sex == "F"


women = sum(tracker(p) for p in people)
assert 2 * k <= women <= len(people) - 2 * k
attack = privacy.tracker_attack(people, is_target, tracker, k, salary)
print(f"four permitted answers {attack.queries}")
print(f"tracked salary {attack.answer:.0f}, true salary {attack.truth:.0f}")
assert attack.direct is None
assert attack.answer == attack.truth

# %%
# Every employee leaks
# --------------------
# The same tracker recovers every salary in the table, and the count query
# (no ``value``) recovers that each target set has exactly one member.

recovered = []
for person in people:
    result = privacy.tracker_attack(
        people, lambda r, p=person: r.name == p.name, tracker, k, salary
    )
    recovered.append(result.answer)
    count = privacy.tracker_attack(people, lambda r, p=person: r.name == p.name, tracker, k)
    assert count.answer == 1
assert recovered == [salary(p) for p in people]

fig, ax = plt.subplots()
ax.scatter([salary(p) for p in people], recovered, color="#2563eb")
ax.plot([30_000, 67_000], [30_000, 67_000], color="#94a3b8", linestyle=":")
ax.set_xlabel("true salary")
ax.set_ylabel("salary recovered by the tracker")
ax.set_title(f"All {len(people)} salaries recovered with k = {k}")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# The database raises :math:`k` to 15. Is "is female" still a general tracker
# for these 40 people? Find the largest :math:`k` for which some tracker of
# the form "age below :math:`a`" exists.
#
# A worked solution is in :doc:`/exercises/privacy`.
