r"""
Kaminsky's DNS cache poisoning (2008)
=====================================

A caching resolver takes the first answer that matches its query's name,
16-bit transaction ID and source port. An off-path attacker who triggers a
lookup and floods forged answers wins each race with probability
:math:`s/S`. Before 2008 a lost race cost a TTL: the real answer was cached.
Dan Kaminsky asked for names that do not exist, each a fresh race, and put
the poison in the authority section, handing the attacker the whole zone.
The July 2008 fix randomized source ports (RFC 5452), multiplying
:math:`S` by about :math:`2^{16}`.

Race for an hour, the classic way and Kaminsky's, with and without random
source ports.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

network = csk.network

# %%
# Four attacks, one hour each
# ---------------------------

runs = {
    (method, ports): network.dns_cache_poisoning(method=method, randomize_ports=ports, seed=1)
    for method in network.DNS_POISON_METHODS
    for ports in (False, True)
}
kaminsky = runs[("kaminsky", False)]
assert kaminsky.success and kaminsky.target == "example.test"
assert not runs[("classic", False)].success
assert not runs[("kaminsky", True)].success
assert abs(kaminsky.expected_races - 2**16 / 100) < 1e-10
won, seconds = kaminsky.races_to_success, kaminsky.time_to_success
print(f"Kaminsky: zone taken after {won} races, {seconds:.0f} s")

# %%
# Expected time to poison
# -----------------------
# Races per second are capped by the query rate for Kaminsky's attack and by
# the TTL for the classic one.

labels = [f"{m}\n{'random ports' if p else 'fixed port'}" for m, p in runs]
days = []
for (method, _), result in runs.items():
    per_race = 86400.0 if method == "classic" else 1 / 10.0
    days.append(result.expected_races * per_race / 86400)

fig, ax = plt.subplots(figsize=(7, 3.8))
ax.bar(labels, days, color=["#f59e0b", "#16a34a", "#dc2626", "#2563eb"])
ax.set(yscale="log", ylabel="expected days to poison", title="100 forged answers per race")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# With random source ports, how many forged answers per race would bring
# Kaminsky's expected time back down to one hour at ten queries a second?
# Is that rate plausible?
#
# A worked solution is in :doc:`/exercises/network`.
