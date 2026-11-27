r"""
Ptacek and Newsham's insertion and evasion attacks (1998)
=========================================================

A network monitor sees packets, not what the end host makes of them. Thomas
Ptacek and Timothy Newsham showed that wherever the two disagree, an
attacker can hide. If TCP segments overlap, one stack keeps the first copy
of each byte and another keeps the last, so a decoy segment that overlaps
the attack lets the monitor reassemble harmless bytes while the host
reassembles the exploit:

.. math::

    \text{evaded} = \text{delivered} \land \lnot\,\text{detected}.

The fix, later called traffic normalization, rewrites the stream so every
receiver sees the same bytes.

Smuggle a toy signature past a monitor under each pair of overlap policies.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

detection = csk.detection

# %%
# Four pairs of policies
# ----------------------

grid = {
    (nids, host): detection.overlap_evasion(nids_policy=nids, host_policy=host)
    for nids in detection.OVERLAP_POLICIES
    for host in detection.OVERLAP_POLICIES
}
for (nids, host), r in grid.items():
    assert r.delivered
    assert r.evaded == (nids != host)
    print(f"monitor {nids:>5}, host {host:>5}: monitor sees {r.nids_stream!r}, evaded {r.evaded}")
trick = grid[("first", "last")]
assert b"TOY-EXPLOIT" in trick.host_stream and b"TOY-EXPLOIT" not in trick.nids_stream

# %%
# Normalization
# -------------
# A normalizer in front of both keeps the first copy of each byte, so they
# agree: here the host gets the decoy, and the exploit never arrives.

fixed = detection.overlap_evasion(nids_policy="first", host_policy="last", normalized=True)
assert fixed.nids_stream == fixed.host_stream
assert not fixed.delivered and not fixed.evaded

fig, ax = plt.subplots(figsize=(5, 3.5))
labels = [f"{n}/{h}" for n, h in grid] + ["first/last\nnormalized"]
values = [r.evaded for r in grid.values()] + [fixed.evaded]
ax.bar(labels, values, color=["#dc2626" if v else "#16a34a" for v in values])
ax.set(
    ylabel="attack evaded",
    yticks=[0, 1],
    yticklabels=["no", "yes"],
    title="Monitor/host overlap policies",
)
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Print the packets of the first/last evasion. Which segment is the decoy,
# and how would a monitor that knew the host's policy (Shankar and Paxson's
# active mapping) avoid normalizing?
#
# A worked solution is in :doc:`/exercises/detection`.
