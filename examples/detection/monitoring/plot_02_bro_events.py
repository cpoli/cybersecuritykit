r"""
Paxson's Bro event engine (1998)
================================

Vern Paxson designed Bro, now Zeek, to separate mechanism from policy. An
event engine turns the packet stream into network-level events, such as a
connection established, rejected or finished, or an HTTP request, and a
policy script, written by the site, decides which events matter. Policy
keeps state across events: a source that racks up many failed connections
raises a ``PortScan`` notice, a request for a sensitive URI a ``HotURI``
notice. The engine needs no knowledge of attacks; the site's policy does.

Feed simulated web traffic with one port scan through the event engine.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

detection = csk.detection
network = csk.network

# %%
# Events
# ------

normal = network.benign_traffic(60.0, 4.0, seed=1)
scan = network.scan_traffic(
    "198.51.100.7", ["203.0.113.10"], range(1, 41), open_ports=[22, 23], start=20.0, seed=2
)
result = detection.bro(network.merge_traffic(normal, scan), scan_threshold=20, hot_uris=["/news"])
counts = {}
for event in result.events:
    counts[event.name] = counts.get(event.name, 0) + 1
assert set(counts) <= set(detection.BRO_EVENTS)
assert counts["connection_rejected"] == 38
print(counts)

# %%
# Notices from the policy
# -----------------------

kinds = [(a.kind, a.src, a.is_attack) for a in result.notices]
assert ("PortScan", "198.51.100.7", True) in kinds
assert all(not bad for kind, _, bad in kinds if kind == "HotURI")
print(f"{len(result.notices)} notices: {sorted({k for k, _, _ in kinds})}")

fig, ax = plt.subplots(figsize=(6.5, 3.5))
names = sorted(counts)
ax.barh(names, [counts[n] for n in names], color="#2563eb")
ax.set(xscale="log", xlabel="events", title="Bro events for one minute of toy traffic")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Spread the scan over four sources, ten ports each. Does the default policy
# still raise a ``PortScan`` notice? Write the change to the policy that
# would, and say what it costs in false alarms.
#
# A worked solution is in :doc:`/exercises/detection`.
