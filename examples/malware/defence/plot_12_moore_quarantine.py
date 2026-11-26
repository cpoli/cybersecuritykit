r"""
Containment needs minutes (Moore, Shannon, Voelker and Savage, 2003)
====================================================================

David Moore, Colleen Shannon, Geoffrey Voelker and Stefan Savage asked what an
automatic defence would need to contain a Code Red-like worm. They compared
two strategies. Address blacklisting blocks each infected host once it has been
spotted, which takes a reaction time :math:`R`. Content filtering blocks the
worm's traffic everywhere once its signature is known. With coverage
:math:`c`, the blocked share of infection is

.. math::

   \text{address: } c\,a(t - R), \qquad \text{content: } c\,a(t) \text{ for } t > R.

Their answer was that content filtering contains at least as well as
blacklisting, and that either needs near-total coverage and a reaction time of
minutes to hours. The model here integrates the equations and blocks nothing.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.malware.visualizers import plot_epidemic_curves

malware = csk.malware

# %%
# Reaction time decides the outcome
# ---------------------------------
# A worm with :math:`K = 1.8` per hour, full coverage, and three reaction times.

for strategy in malware.QUARANTINE_STRATEGIES:
    for reaction in (0.5, 2.0, 8.0):
        run = malware.quarantine_worm(1.8, reaction, 1.0, duration=30, strategy=strategy)
        print(f"{strategy:>7}, R = {reaction} h: final {run.infected[-1]:.4f}")

# %%
# Content filtering beats blacklisting
# ------------------------------------
# With a two-hour reaction time, content filtering holds the worm below 1% of
# hosts, while blacklisting lets it reach nearly all of them.

content = malware.quarantine_worm(1.8, 2.0, 1.0, duration=30, strategy="content")
address = malware.quarantine_worm(1.8, 2.0, 1.0, duration=30, strategy="address")
assert content.infected[-1] < 0.01 and address.infected[-1] > 0.9

ax = plot_epidemic_curves(
    {"content filtering": content.infected, "address blacklisting": address.infected},
    times=content.times,
    title="Containment with a two-hour reaction time",
)
ax.set_xlabel("hours")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Keep the two-hour reaction time and lower the coverage of content filtering.
# Below what coverage does the worm escape?
#
# A worked solution is in :doc:`/exercises/malware`.
