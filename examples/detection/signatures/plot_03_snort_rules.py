r"""
Roesch's Snort rules (1999)
===========================

Martin Roesch wrote Snort as a "lightweight" network intrusion detector: a
one-line rule names an action, a protocol, source and destination addresses
and ports, and options in parentheses, such as a message, TCP flags and the
byte strings the payload must contain. The engine checks the cheap header
fields first and runs the content search only on packets whose header
matches, so most packets cost a few comparisons. Rules became the shared
language of signature detection.

Run three toy rules over simulated web traffic with a port scan mixed in.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

detection = csk.detection
network = csk.network

# %%
# A day at the toy web server
# ---------------------------
# Benign clients fetch pages; one source scans the server's low ports.

normal = network.benign_traffic(60.0, 4.0, seed=1)
servers = sorted({p.dst for p in normal.packets if p.dport == 80})
scan = network.scan_traffic("198.51.100.7", servers[:1], range(1, 41), start=20.0, seed=2)
traffic = network.merge_traffic(normal, scan)

rules = [
    'alert tcp any any -> 203.0.113.0/24 80 (msg:"news fetch"; content:"GET /news"; sid:1;)',
    'alert tcp any any -> any any (msg:"syn probe"; flags:S; sid:2;)',
    'alert tcp any any -> any 80 (msg:"toy exploit"; content:"TOY-EXPLOIT"; nocase; sid:3;)',
]
parsed = [detection.parse_rule(r) for r in rules]
assert [r.sid for r in parsed] == [1, 2, 3]
result = detection.snort(traffic, parsed)
kinds = {}
for alert in result.alerts:
    kinds.setdefault(alert.kind, []).append(alert)
assert "toy exploit" not in kinds
assert result.header_matches < 2 * result.packets
print(
    f"{result.packets} packets, {result.header_matches} header matches, {len(result.alerts)} alerts"
)

# %%
# Which rule fired on what
# ------------------------
# The SYN rule is the noisy one: every benign handshake starts with a SYN.

attacks = {k: sum(a.is_attack for a in v) for k, v in kinds.items()}
benign = {k: len(v) - attacks[k] for k, v in kinds.items()}
assert attacks["syn probe"] == 40 and benign["syn probe"] > 0
assert attacks.get("news fetch", 0) == 0

fig, ax = plt.subplots(figsize=(6, 3.5))
names = sorted(kinds)
ax.bar(names, [benign[k] for k in names], color="#2563eb", label="benign")
ax.bar(
    names,
    [attacks[k] for k in names],
    bottom=[benign[k] for k in names],
    color="#dc2626",
    label="scan",
)
ax.set(ylabel="alerts", title="Alerts per Snort rule")
ax.legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Rewrite the SYN rule so it fires only on the scan. Which header field or
# option separates the scanner's SYNs from the clients', and would that hold
# against a scanner that changes it?
#
# A worked solution is in :doc:`/exercises/detection`.
