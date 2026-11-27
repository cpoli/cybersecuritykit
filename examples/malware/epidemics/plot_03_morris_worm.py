r"""
The Morris worm's runaway load (Morris, 1988)
=============================================

On 2 November 1988 a worm written by Robert Tappan Morris spread across the
Internet through holes in ``sendmail``, ``fingerd`` and trusted ``rsh`` hosts.
To stop administrators from faking an "already infected" reply, a copy that
found another copy on its host still stayed with probability 1/7. That one
constant made the worm a denial of service: copies kept piling up on hosts that
were already infected. With :math:`p` the chance that a re-infecting copy
stays, the expected load grows each step roughly as

.. math::

   c_{t+1} \approx c_t \left(1 + p\right) \quad \text{once every host is infected}.

Hosts here are integers and a "copy" is a counter. Nothing runs or spreads.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.malware.visualizers import plot_epidemic_curves, plot_morris_load

malware = csk.malware

# %%
# Every host falls within a few dozen steps
# -----------------------------------------
# On 200 hosts the worm reaches all of them, whatever the value of :math:`p`.

ps = [0.0, 1 / 14, 1 / 7, 1 / 3]
runs = [malware.morris_worm(200, steps=40, immortal_probability=p, seed=1) for p in ps]
assert all(r.infected[-1] == 200 for r in runs)

# %%
# The 1/7 rule decides the load
# -----------------------------
# Without the rule each host keeps one copy. With 1/7, each host runs dozens
# of copies after 40 steps, and that is what slowed machines to a halt.

for p, r in zip(ps, runs, strict=True):
    print(f"p = {p:.3f}: {r.load:,.1f} copies per host")
assert runs[0].load == 1.0
assert runs[2].load > 5 * runs[1].load and runs[3].load > runs[2].load

fig, (left, right) = plt.subplots(1, 2, figsize=(10, 4))
plot_epidemic_curves({"hosts infected (p = 1/7)": [i / 200 for i in runs[2].infected]}, ax=left)
plot_morris_load(runs, ax=right)
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Morris could have made a copy exit whenever it met another copy. Run
# ``morris_worm`` with ``immortal_probability=0`` and compare how long it takes to
# reach every host. What did the 1/7 rule buy the worm, and what did it cost?
#
# A worked solution is in :doc:`/exercises/malware`.
