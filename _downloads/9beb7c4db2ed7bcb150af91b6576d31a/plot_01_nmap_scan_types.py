r"""
Nmap's scan types (Fyodor, Phrack 51, 1997)
===========================================

Fyodor's "The Art of Port Scanning" collected the ways a scanner reads a
host's ports from how its TCP stack answers, and released Nmap to run them.
A *connect* scan completes the handshake, so the service may log it; a *SYN*
scan resets after the SYN-ACK and the application never hears of it. The
*FIN*, *Xmas* and *null* scans use a line of RFC 793: a closed port answers
a segment without SYN, RST or ACK with RST, and an open port stays silent.
Windows stacks ignored that line and answered RST everywhere.

Scan one simulated host with each technique, then a Windows-style host.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.network import visualizers

network = csk.network

# %%
# Six techniques, one host
# ------------------------

host = network.HostStack("203.0.113.20", open_ports=(22, 80), filtered_ports=(25,))
ports = [21, 22, 25, 80]
results = {kind: network.port_scan(host, ports, kind=kind, seed=1) for kind in network.SCAN_KINDS}
assert dict(results["syn"].states)[22] == "open"
assert dict(results["fin"].states)[22] == "open|filtered"
assert dict(results["ack"].states)[25] == "filtered"
assert results["connect"].logged == 2 and results["syn"].logged == 0
for kind, result in results.items():
    print(f"{kind:8} logged={result.logged}", dict(result.states))

# %%
# A stack that breaks RFC 793
# ---------------------------

windows = network.HostStack("203.0.113.21", open_ports=(22, 80), style="windows")
fin = network.port_scan(windows, ports, kind="fin", seed=1)
assert all(state == "closed" for _, state in fin.states)

fig, axes = plt.subplots(1, 3, figsize=(13, 3.6))
visualizers.plot_scan_result(results["syn"], ax=axes[0])
visualizers.plot_scan_result(results["fin"], ax=axes[1])
visualizers.plot_scan_result(fin, ax=axes[2])
axes[2].set_title("fin scan of a Windows stack")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Combine the FIN scan and the SYN scan of the Windows host to tell it apart
# from an RFC 793 host. Which ports give the answer away?
#
# A worked solution is in :doc:`/exercises/network`.
