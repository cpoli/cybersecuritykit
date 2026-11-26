r"""
A profile worm on a friendship graph (Samy, 2005)
=================================================

On 4 October 2005 Samy Kamkar's script, stored in his MySpace profile, ran in
the browser of everyone who viewed the page. It added Samy as a friend and
copied itself into the viewer's own profile. Over a million profiles carried it
within about 20 hours. No one had to open anything: viewing a page was enough,
so the worm spread as fast as people browsed. If every carrier is viewed
:math:`v` times per step, the early growth is

.. math::

   I_{t+1} \approx I_t\,(1 + v).

Profiles are graph nodes and a "view" is a random neighbour. Nothing here is a
script, a page or a browser.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.malware.visualizers import plot_epidemic_curves

malware = csk.malware

# %%
# Five thousand profiles
# ----------------------
# Friendships follow a scale-free graph. With one view per step the worm
# covers every profile in under 30 steps.

friends = malware.barabasi_albert_graph(5000, 3, seed=1)
slow = malware.profile_worm(friends, views_per_step=1, steps=40, seed=1)
fast = malware.profile_worm(friends, views_per_step=2, steps=40, seed=1)
print(
    "steps to 99%:", [next(t for t, f in enumerate(c.fractions) if f >= 0.99) for c in (slow, fast)]
)
assert slow.final_fraction == 1.0 and fast.final_fraction == 1.0

# %%
# Browsing speed is spreading speed
# ---------------------------------
# Doubling the views per step nearly halves the time to reach half the
# profiles.


def half_time(curve):
    return next(t for t, f in enumerate(curve.fractions) if f >= 0.5)


print("steps to half:", half_time(slow), half_time(fast))
assert half_time(fast) < 0.6 * half_time(slow)

ax = plot_epidemic_curves(
    {"1 view per step": slow.fractions, "2 views per step": fast.fractions},
    title="Profile worm on 5000 profiles",
)
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Run the worm on an Erdős-Rényi graph with the same mean degree (6). Does it
# spread faster or slower than on the scale-free graph, and why?
#
# A worked solution is in :doc:`/exercises/malware`.
