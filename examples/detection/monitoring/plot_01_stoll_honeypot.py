r"""
Stoll's honeypot for the Lawrence Berkeley intruder (1988)
==========================================================

In 1986 Clifford Stoll traced a 75-cent accounting error at Lawrence
Berkeley Laboratory to an intruder using the lab as a stepping stone into
military networks. To hold him on the line long enough for a trace, Stoll
invented the files of a fictitious "SDInet" project; the intruder took the
bait. The principle became the honeypot: a resource with no legitimate use,
so that any contact with it is suspect and the false-alarm rate is, by
construction, close to zero:

.. math::

    P(\text{attack} \mid \text{contact}) \approx 1.

Place one decoy among simulated hosts and see who touches it.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

detection = csk.detection
network = csk.network

# %%
# A sweep past a decoy
# --------------------
# Clients talk to their servers; a scanner sweeps the 203.0.113.0/24
# documentation block, and 203.0.113.44 is a decoy that serves nothing.

normal = network.benign_traffic(60.0, 4.0, seed=1)
targets = [network.host_address(2, i) for i in range(1, 60)]
scan = network.scan_traffic("198.51.100.7", targets, [22], start=5.0, seed=2)
traffic = network.merge_traffic(normal, scan)
result = detection.honeypot(traffic, ["203.0.113.44"])
assert result.sources == ("198.51.100.7",)
assert result.confusion.fp == 0 and result.confusion.tp == 1
assert result.confusion.tn == len({p.src for p in normal.packets if p.src.startswith("192.0.2.")})
print(f"decoy contacted by {result.sources}; {result.confusion.tn} other sources never touched it")

# %%
# More decoys, faster capture
# ---------------------------
# The scanner visits addresses in random order, so it reaches a decoy sooner
# when more of the address space is bait.

counts = [1, 2, 4, 8]
first_contact = []
for k in counts:
    decoys = [network.host_address(2, 20 + 4 * i) for i in range(k)]
    caught = detection.honeypot(traffic, decoys)
    first_contact.append(min(a.time for a in caught.alerts) - 5.0)
    assert caught.confusion.fp == 0
print("seconds to first contact:", [round(t, 2) for t in first_contact])
assert first_contact == sorted(first_contact, reverse=True)

fig, ax = plt.subplots(figsize=(6, 3.5))
ax.plot(counts, first_contact, "o-", color="#dc2626")
ax.set(
    xlabel="decoys in the /24", ylabel="seconds into the scan", title="Time to first decoy contact"
)
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# A careful intruder only connects to hosts named in DNS answers he has seen.
# Which simulated traffic would the decoy then miss, and what bait, like
# Stoll's SDInet files, would draw him in?
#
# A worked solution is in :doc:`/exercises/detection`.
