r"""
Zanzibar and relationship-based access control (Pang et al., 2019)
==================================================================

Google's Zanzibar stores every access fact as a relation tuple
``object#relation@user``, where the user may itself be a set of users such
as ``group:eng#member``. Each namespace rewrites a relation in terms of
others, so that every editor is a viewer and the viewers of a folder view
its documents. A check is a search of the tuple graph:

.. math::

   \text{check}(o, r, u) \iff u \in \operatorname{rewrite}_r(o).

The paper reported trillions of tuples and millions of checks a second
across Calendar, Drive, Maps, Photos and YouTube.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.access.visualizers import plot_decisions

access = csk.access

# %%
# Tuples and rewrites
# -------------------
# Alice owns the readme, the eng group can view the folder that holds it,
# and Bob is in eng.

store = [
    access.relation_tuple(t)
    for t in [
        "doc:readme#owner@alice",
        "doc:readme#parent@folder:eng",
        "folder:eng#viewer@group:eng#member",
        "group:eng#member@bob",
    ]
]
config = {
    "doc": {
        "editor": [("this",), ("computed_userset", "owner")],
        "viewer": [
            ("this",),
            ("computed_userset", "editor"),
            ("tuple_to_userset", "parent", "viewer"),
        ],
    }
}

# %%
# Checks
# ------
# Alice views the readme because owners are editors and editors are
# viewers. Bob views it through the folder and the group. Carol is in no
# tuple at all.

checks = [
    ("alice", "viewer"),
    ("alice", "editor"),
    ("bob", "viewer"),
    ("bob", "editor"),
    ("carol", "viewer"),
]
results = [access.zanzibar_check(store, config, "doc:readme", r, u) for u, r in checks]
for (u, r), res in zip(checks, results, strict=True):
    print(
        f"{u:5} {r:6} {res.allowed!s:5} via {[f'{t.obj}#{t.relation}@{t.user}' for t in res.path]}"
    )
assert [res.allowed for res in results] == [True, True, True, False, False]
assert len(results[2].path) == 3

ax = plot_decisions(
    [res.allowed for res in results], [f"{u} {r}" for u, r in checks], title="doc:readme"
)
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Remove Bob from the group with one tuple deletion. How many checks
# change? Then give folders the rewrite ``viewer = this + parent's viewer``
# and store ``folder:eng#parent@folder:root``. Which one more tuple lets
# Carol view the readme?
#
# A worked solution is in :doc:`/exercises/access`.
