r"""
The virus throttle (Williamson, 2002)
=====================================

Matthew Williamson at HP Labs noticed that people connect to a few hosts again
and again, while a worm connects to a new host almost every time. His throttle
keeps a small working set of recent destinations. A connection to one of them
goes out at once; a new destination waits in a queue that releases one host
per tick. A person rarely notices. A worm making :math:`\lambda` new contacts a
second against a release rate :math:`r` builds a queue that grows as

.. math::

   Q(t) \approx (\lambda - r)\, t,

which slows it down and also makes it easy to detect. Destinations here are
names under ``cybersecuritykit.constants.EXAMPLE_DOMAIN``; nothing is
contacted.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.malware.visualizers import plot_throttle

malware = csk.malware

# %%
# A person browsing
# -----------------
# Ten minutes of requests to five familiar hosts at one every two seconds.
# With a five-host working set, only the first visit to each host waits, and
# never for more than a couple of seconds.

person = malware.request_stream(600, rate=0.5, distinct=5, seed=1)
calm = malware.virus_throttle(person, working_set=5, rate=1.0)
print("person:", len(person), "requests, longest delay", max(calm.delays))
assert max(calm.delays) < 2.0 and sum(d > 0 for d in calm.delays) <= 5

# %%
# A worm
# ------
# One minute of 20 requests a second to fresh destinations. The queue grows by
# about 19 hosts a second, so the worm's last contacts wait almost twenty
# minutes.

worm = malware.request_stream(60, rate=20, distinct=100_000, seed=1)
slowed = malware.virus_throttle(worm, working_set=5, rate=1.0)
print("worm:", len(worm), "requests, longest queue", max(slowed.queue))
assert max(slowed.queue) > 1000 and max(slowed.delays) > 15 * 60

ax = plot_throttle(slowed)
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Raise ``distinct`` for the person until some requests start to wait. How
# many familiar hosts can a five-entry working set absorb at this request rate?
#
# A worked solution is in :doc:`/exercises/malware`.
