r"""
The take-grant model (Jones, Lipton and Snyder, 1976)
=====================================================

HRU safety is undecidable because its commands are arbitrary. The
take-grant model allows only four graph rewriting rules: take, grant,
create and remove. With those rules safety becomes a graph property that
can be decided in linear time. In a graph of subjects only, :math:`x` can
obtain :math:`\alpha` over :math:`y` exactly when

.. math::

   \exists\, s \in \operatorname{island}(x) :\ s \xrightarrow{\alpha} y,

where an island is a maximal set of subjects connected by take or grant
edges, in either direction.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.access.visualizers import plot_take_grant

access = csk.access

# %%
# Three islands
# -------------
# Alice can take from Bob and Carol can grant to Bob, so Alice, Bob and Carol
# form one island. Carol holds read over Dave. Erin holds write over Dave but
# has no take or grant edges, so she is an island of her own.

subjects = ["alice", "bob", "carol", "dave", "erin"]
graph = access.take_grant_graph(
    subjects,
    [],
    [("alice", "bob", "t"), ("carol", "bob", "g"), ("carol", "dave", "r"), ("erin", "dave", "w")],
)
islands = access.take_grant_islands(graph)
print([sorted(island) for island in islands])
assert frozenset({"alice", "bob", "carol"}) in islands

# %%
# The theorem against the rules
# -----------------------------
# The theorem answers by looking at islands. Applying the rules to a fixed
# point gives the same answer, together with a derivation.

for x in ["alice", "bob", "carol", "erin"]:
    theorem = access.take_grant_can_share(graph, "r", x, "dave")
    rules = access.take_grant_share(graph, "r", x, "dave")
    print(
        f"{x:6} theorem={theorem!s:5} rules={rules.shared!s:5}", [s.rule for s in rules.derivation]
    )
    assert theorem == rules.shared

alice = access.take_grant_share(graph, "r", "alice", "dave")
assert [step.rule for step in alice.derivation] == ["grant", "take"]
assert not access.take_grant_can_share(graph, "r", "erin", "dave")

# %%
# Carol grants her read edge to Bob, and Alice takes it from Bob. The edge
# pointed the wrong way for Alice to take from Carol directly, but the
# island still connects them.

ax = plot_take_grant(graph)
ax.set_title("t: take, g: grant, r: read, w: write")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Reverse Alice's edge, so that Bob holds take over Alice. Can Alice still
# obtain read over Dave? Check the theorem and give the derivation the rules
# find.
#
# A worked solution is in :doc:`/exercises/access`.
