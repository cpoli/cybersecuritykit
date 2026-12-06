r"""
Amplification hell (Rossow, 2014)
=================================

A UDP server answers whoever the source address claims to be. If its
response is much larger than the request, an attacker who forges the
victim's address gets free bandwidth: the *bandwidth amplification factor*
(BAF) is the ratio of UDP payload lengths. Christian Rossow measured
fourteen protocols; NTP's ``monlist`` reached 556.9 and carried the record
attacks of early 2014. The cure for every amplifier at once is source-address
validation at the attacker's network (BCP 38).

Plot the published factors, measure one DNS factor from encoded messages,
and size an attack.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.network import visualizers

network = csk.network

# %%
# A DNS factor from real message sizes
# ------------------------------------
# A 34-byte query for ``big.example.test`` returns 60 A records.

dns = network.dns_amplification(records=60)
assert dns.request_bytes == 34
assert abs(dns.factor - 994 / 34) < 1e-10
print(f"DNS: {dns.request_bytes} -> {dns.response_bytes} bytes, BAF {dns.factor:.1f}")

# %%
# Sizing an attack
# ----------------
# One attacker with 1 Mbit/s of uplink, spread over 1000 reflectors.

ntp = network.reflection_attack("ntp", uplink=1e6, reflectors=1000)
ours = network.reflection_attack(dns, uplink=1e6, reflectors=1000)
assert abs(ntp.victim_bandwidth - 556.9e6) < 1e-3
print(f"NTP: {ntp.victim_bandwidth / 1e6:.0f} Mbit/s")
print(f"DNS: {ours.victim_bandwidth / 1e6:.0f} Mbit/s")

fig, ax = plt.subplots(figsize=(7, 4.5))
visualizers.plot_amplification_factors(ax=ax)
ax.axvline(dns.factor, color="#dc2626", linestyle="--", label="measured DNS")
ax.legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# How many records must the DNS response carry for its BAF to pass that of
# CharGen? Use :func:`~cybersecuritykit.network.systems.amplification.dns_amplification` and check
# the answer against the 512-byte limit of classic DNS over UDP.
#
# A worked solution is in :doc:`/exercises/network`.
