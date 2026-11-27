r"""
Challenge-response authentication (CHAP, RFC 1994, 1996)
========================================================

PPP's first authentication protocol sent the password in the clear. CHAP
keeps the secret off the link: the server sends an identifier and a fresh
random challenge, and the client answers

.. math::

   r = \mathrm{MD5}(\text{id} \,\|\, \text{secret} \,\|\, \text{challenge}).

A recorded response is useless against the next challenge, but it is a
salted hash of the secret: an eavesdropper can test password guesses against
it offline. Simulate exchanges, try a replay, and crack recorded responses
on a synthetic corpus.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.auth.visualizers import plot_crack_curve

auth = csk.auth

# %%
# An exchange and a replay
# ------------------------
# The server checks the response against its own copy of the secret. A
# replayed response fails once the challenge changes.

exchange = auth.chap_exchange("peer001", "kabo42", seed=1996)
print(f"challenge {exchange.challenge.hex()}, response {exchange.response.hex()}")
assert auth.chap_verify(1, "kabo42", exchange.challenge, exchange.response)
fresh = auth.chap_challenge(seed=1997)
assert not auth.chap_verify(1, "kabo42", fresh, exchange.response)

# %%
# Offline guessing on recorded exchanges
# --------------------------------------
# An eavesdropper records one exchange from each of 150 peers. Each challenge
# acts like a salt, so every guess costs one hash per peer still uncracked,
# yet weak secrets fall all the same.

secrets = auth.synthetic_corpus(150, vocabulary_size=200, seed=1996)
recorded = [
    auth.chap_exchange(f"peer{i:03d}", s, identifier=i % 256, seed=i) for i, s in enumerate(secrets)
]
words = auth.synthetic_vocabulary(200)
results = {
    "dictionary": auth.chap_dictionary_attack(recorded, words),
    "mangled dictionary": auth.chap_dictionary_attack(recorded, auth.mangle(words, auth.RULES)),
}
for name, result in results.items():
    print(f"{name}: {result.fraction:.1%} cracked, {result.hashes} MD5 calls")
    assert all(secrets[int(user[4:])] == s for user, s in result.cracked.items())
bare, mangled = results.values()
assert 0 < bare.fraction < mangled.fraction

ax = plot_crack_curve(results)
ax.set_title("Offline guessing against recorded CHAP exchanges")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# CHAP requires the server to store the secret itself, not a hash of it. Explain
# why, and what a stolen server database gives an attacker compared with a
# stolen salted password file.
#
# A worked solution is in :doc:`/exercises/auth`.
