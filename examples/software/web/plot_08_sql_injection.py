r"""
SQL injection (rain.forest.puppy, 1998)
=======================================

In Phrack 54 (December 1998) rain.forest.puppy showed that web pages which
paste form fields into SQL let the user write SQL. A login page that builds

.. code-block:: sql

   SELECT name, role FROM users WHERE name = '<name>' AND password = '<password>'

ends the name string when the name contains a quote, so ``admin' --`` keeps
only ``name = 'admin'`` and comments out the password test, and
``' OR '1' = '1`` turns the condition into a tautology:

.. math::

   (\text{name} = \text{''}) \lor (\text{'1'} = \text{'1'}) \;\equiv\; \top.

The fix separates code from data: the statement is sent with ``?``
placeholders and the fields are bound after parsing, so a bound value is
always one value. The toy query language runs over a three-row table of
``example.test`` accounts.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

sw = csk.software

# %%
# The login page
# --------------

honest = sw.login("alice", "rabbit hole")
wrong = sw.login("alice", "guess")
print(honest.sql)
print(honest.user, wrong.user)
assert honest.user == "alice" and wrong.user is None

# %%
# Commenting out the password check
# ---------------------------------

attack = sw.sql_injection()
print(attack.sql)
print("logged in as", attack.user)
assert attack.user == "admin"

# %%
# A tautology returns every row
# -----------------------------

tautology = sw.login("x", "' OR '1' = '1")
print(tautology.sql)
print(tautology.rows)
assert len(tautology.rows) == len(sw.USERS)

# %%
# Parameterized queries
# ---------------------

fixed = [
    sw.login("alice", "rabbit hole", parameterized=True),
    sw.login("alice", "guess", parameterized=True),
    sw.sql_injection(parameterized=True),
    sw.login("x", "' OR '1' = '1", parameterized=True),
]
print(fixed[2].sql)
assert [r.user for r in fixed] == ["alice", None, None, None]

labels = ["honest", "wrong password", "admin' --", "' OR '1'='1"]
pasted = [len(r.rows) for r in (honest, wrong, attack, tautology)]
bound = [len(r.rows) for r in fixed]
fig, ax = plt.subplots(figsize=(8, 3.5))
xs = range(len(labels))
ax.bar([x - 0.2 for x in xs], pasted, width=0.4, label="pasted into the string")
ax.bar([x + 0.2 for x in xs], bound, width=0.4, label="bound parameters")
ax.set_xticks(list(xs), labels)
ax.set_ylabel("rows returned")
ax.set_title("SQL injection against the toy login page")
ax.legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Without knowing any name, log in as ``bob``: write a password field that
# selects only bob's row from the vulnerable page.
#
# A worked solution is in :doc:`/exercises/software`.
