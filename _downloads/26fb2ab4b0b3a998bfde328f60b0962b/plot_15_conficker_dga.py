r"""
Domain generation (Conficker, 2008-2009)
========================================

Conficker had no fixed server name for defenders to seize. Each day every bot
derived a fresh list of names from the date, and the botmaster registered just
one of them. Conficker.A generated 250 names a day and tried them all, so the
Conficker Working Group pre-registered all 250 every day. Conficker.C generated
50,000 names and tried a random 500, too many to pre-register. If the
botmaster registers :math:`r` of :math:`n` names and a bot tries :math:`c`, it
finds one with probability

.. math::

   P = 1 - \binom{n - r}{c} \Big/ \binom{n}{c}.

Names here are hash-derived labels under
``cybersecuritykit.constants.EXAMPLE_DOMAIN``. Nothing is registered or
looked up.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.constants import EXAMPLE_DOMAIN
from cybersecuritykit.malware.visualizers import plot_rendezvous

malware = csk.malware

# %%
# Every bot computes the same list
# --------------------------------
# The list depends only on the seed and the day.

today = malware.generate_domains(day=0, count=250)
print(today[:3])
assert today == malware.generate_domains(day=0, count=250)
assert all(name.endswith("." + EXAMPLE_DOMAIN) for name in today)

# %%
# Sinkholing Conficker.A
# ----------------------
# If defenders register every name first, each bot reaches a sinkhole.

bot = malware.rendezvous(today, attacker=[], sinkholed=today, contacts=250, seed=1)
assert bot.outcome == "sinkhole"

# %%
# Conficker.C's trade-off
# -----------------------
# One registered name out of 50,000 is found by only 1% of bots each day, but
# defenders would have to register 50,000 names a day to stop it.

assert malware.rendezvous_probability(250, 250, 1) == 1.0
p = malware.rendezvous_probability(50_000, 500, 1)
print(f"Conficker.C, one name registered: {p:.4f}")
assert abs(p - 0.01) < 1e-10
assert malware.rendezvous_probability(50_000, 500, 100) > 0.6

ax = plot_rendezvous(50_000, 100, list(range(1, 2001, 20)))
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Simulate a day of Conficker.C with ``rendezvous`` on 50,000 generated names,
# 100 registered by the botmaster, and 500 contacts per bot, over 1000 seeds.
# Does the share of bots that reach the botmaster match the formula?
#
# A worked solution is in :doc:`/exercises/malware`.
