r"""
The attacker who owns the network (Dolev and Yao, 1983)
=======================================================

Danny Dolev and Andrew Yao fixed the threat model that protocol analysis
still uses: the attacker reads, blocks, reorders and forges every message,
but treats cryptography as perfect. She can split pairs, build new ones,
encrypt with any key she knows, and decrypt only with the matching key. A
secret is safe if it is not in the closure of her knowledge under those
rules.

Model what an attacker learns from one message of the Needham-Schroeder
public-key protocol, once as an outsider and once as a legitimate but
dishonest participant ``I``.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.protocols.visualizers import plot_knowledge_growth

Atom, Enc = csk.protocols.Atom, csk.protocols.Encrypted
Pk, Sk = csk.protocols.PublicKey, csk.protocols.PrivateKey
pair = csk.protocols.pair

# %%
# An outsider sees Alice's first message to Bob
# ---------------------------------------------
# The message ``{Na, A}pk(B)`` is sealed for Bob, and no rule opens it
# without Bob's private key.

outsider = csk.protocols.dolev_yao(
    {Enc(pair(Atom("Na"), Atom("A")), Pk("B")), Pk("B"), Sk("I")}, Atom("Na")
)
print("outsider derives Na:", outsider.derivable)
assert not outsider.derivable

# %%
# A participant that Alice talks to
# ---------------------------------
# When Alice starts a session with ``I``, the message is sealed for ``I``:
# she decrypts it, splits the pair, and holds Alice's nonce, which she can
# re-encrypt for Bob. That is the first step of Lowe's attack.

insider = csk.protocols.dolev_yao(
    {Enc(pair(Atom("Na"), Atom("A")), Pk("I")), Sk("I"), Pk("B"), Atom("A"), Atom("B")},
    Atom("Na"),
)
print("insider derives Na:", insider.derivable, "knowledge per round:", insider.sizes)
assert insider.derivable
assert csk.protocols.dolev_yao_derivable(insider.knowledge, Enc(Atom("Na"), Pk("B")))

fig, ax = plt.subplots(figsize=(7, 4))
plot_knowledge_growth(insider, ax=ax)
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Give the outsider Bob's private key as well. Does she now derive ``Na``?
# What does that say about the model's assumption that keys stay secret?
#
# A worked solution is in :doc:`/exercises/protocols`.
