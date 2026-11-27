r"""
Honeywords (Juels and Rivest, 2013)
===================================

Password files keep being stolen and cracked, often long before anyone
notices. Ari Juels and Ronald Rivest proposed storing, for every account,
:math:`k` *sweetwords*: the real password and :math:`k - 1` honeywords that
look like it. A separate honeychecker holds only the index of the real one.
A thief who cracks every hash must still guess, and a honeyword login raises
an alarm, so a single attempt is detected with probability

.. math::

   P(\text{alarm}) = 1 - \frac{1}{k}.

Generate honeywords by tail-tweaking, check logins, and measure detection
for several values of :math:`k`.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.auth.visualizers import plot_honeyword_detection

auth = csk.auth

# %%
# Sweetwords for one account
# --------------------------
# Tail-tweaking replaces each of the last three characters by a random one of
# the same class, so the decoys share the real password's shape.

sweet = auth.honeywords("kabo42!", 8, seed=2013)
print(sweet.sweetwords)
assert len(set(sweet.sweetwords)) == 8
assert auth.honeychecker_login(sweet, "kabo42!") == "accept"
decoy = next(w for w in sweet.sweetwords if w != "kabo42!")
assert auth.honeychecker_login(sweet, decoy) == "alarm"
assert auth.honeychecker_login(sweet, "wrong") == "reject"

# %%
# Detecting the thief
# -------------------
# The thief logs in once to each of 500 accounts with a uniformly chosen
# sweetword. The alarm rate tracks :math:`1 - 1/k`.

corpus = auth.synthetic_corpus(500, seed=2013)
attacks = [auth.honeyword_attack(corpus, k=k, seed=k) for k in (2, 4, 8, 20, 50)]
for attack in attacks:
    expected = 1 - 1 / attack.k
    print(f"k = {attack.k:2d}: alarm rate {attack.detection_rate:.3f}, expected {expected:.3f}")
    assert abs(attack.detection_rate - expected) < 0.07

ax = plot_honeyword_detection(attacks)
ax.set_title("Honeyword alarms after a stolen file")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# With :math:`k = 20`, how likely is a thief who tries one sweetword on each of
# :math:`m` accounts to trigger no alarm at all? How many accounts can the thief
# try before the chance of staying undetected falls below one in a thousand?
#
# A worked solution is in :doc:`/exercises/auth`.
