r"""
The kill switch (WannaCry, 2017)
================================

WannaCry spread on 12 May 2017 through SMB on unpatched Windows hosts and
encrypted their files. Before doing anything else, each new copy looked up one
long, unregistered domain name and exited if the name resolved. Marcus Hutchins
registered the name that afternoon to track the outbreak, and new copies
stopped running. Copies already running were not affected. If the name is
registered at step :math:`t_k`, the running count freezes:

.. math::

   I(t) = I(t_k) \quad \text{for } t > t_k.

Here the switch is :data:`~cybersecuritykit.malware.systems.kill_switch.KILL_SWITCH_DOMAIN`, a name
under ``cybersecuritykit.constants.EXAMPLE_DOMAIN``, and "resolving" it is
a comparison of step numbers.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.malware.visualizers import plot_epidemic_curves

malware = csk.malware

# %%
# Without the switch
# ------------------
# Each running copy contacts two hosts per step; 5000 hosts fall in about a
# dozen steps.

print("kill switch:", malware.KILL_SWITCH_DOMAIN)
never = malware.kill_switch_worm(5000, 2, 25, seed=1)
assert never.running[-1] == 5000 and never.stopped[-1] == 0

# %%
# Registering the name
# --------------------
# Registered at step 4, the switch freezes the worm at 80 hosts. Every host
# reached afterwards starts a copy that exits at once.

early = malware.kill_switch_worm(5000, 2, 25, registration_step=4, seed=1)
late = malware.kill_switch_worm(5000, 2, 25, registration_step=8, seed=1)
print("running at the end:", early.running[-1], late.running[-1])
assert early.running[-1] == early.running[4] and late.running[-1] == late.running[8]
assert early.running[-1] < late.running[-1] < 5000

ax = plot_epidemic_curves(
    {
        "never registered": never.running,
        "registered at step 8": late.running,
        "registered at step 4": early.running,
    },
    title="WannaCry's kill switch",
    ylabel="running copies",
)
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# The check ran once at start-up. Count how many hosts the early registration
# protected, using ``stopped``, and explain why those hosts were still exposed
# to a variant without the check.
#
# A worked solution is in :doc:`/exercises/malware`.
