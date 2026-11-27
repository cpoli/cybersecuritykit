r"""
Matching conversations (Bellare and Rogaway, 1993)
==================================================

Protocol flaws kept turning up after publication, so Mihir Bellare and
Phillip Rogaway defined what a mutual authentication protocol must achieve:
whenever a party accepts, its partner must have had a *matching
conversation*, the same messages in the same order. Against that definition
they proved a simple challenge-response protocol secure, provided each MAC
names the party that sent it.

A protocol whose MAC omits the identity fails the definition: Mallory opens a
second session with Alice and reflects Alice's own answers back, so Alice
accepts "Bob" though Bob never took part.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.protocols.visualizers import plot_sequence_diagram

# %%
# A reflection attack
# -------------------
# ``M(B)`` is Mallory posing as Bob. She uses Alice's second session as an
# oracle for the MAC that the first session expects.

attack = csk.protocols.reflection_attack()
print(f"accepted={attack.accepted}, matching={attack.matching}, sessions={attack.sessions}")
assert attack.accepted and not attack.matching

# %%
# Naming the sender in the MAC
# ----------------------------
# ``MAC(A, Na)`` cannot be reused as ``MAC(B, Na)``, so the reflected answer
# fails and Alice rejects.

bound = csk.protocols.reflection_attack(bind_identities=True)
assert not bound.accepted
honest = csk.protocols.reflection_attack(bind_identities=True, attacker=False)
assert honest.accepted and honest.matching

fig, axes = plt.subplots(1, 2, figsize=(12, 4.5))
plot_sequence_diagram(attack.transcript, ax=axes[0], title="MAC(Na): Alice accepts")
plot_sequence_diagram(bound.transcript, ax=axes[1], title="MAC(A, Na): Alice rejects")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Run the attack against the unbound protocol with ``attacker=False``. Is the
# honest run a matching conversation? Explain why passing honest runs says
# nothing about the definition.
#
# A worked solution is in :doc:`/exercises/protocols`.
