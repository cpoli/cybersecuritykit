r"""
The Dyn DDoS (21 October 2016)
==============================

On 21 October 2016 the Mirai botnet, made of cameras, video recorders and
routers that still had factory passwords, flooded the managed DNS provider
Dyn in three waves. Sites whose name servers sat only at Dyn could not be
resolved for hours. The bots sent ordinary-looking queries, and resolvers
whose lookups failed retried, adding legitimate load just when capacity ran
short.

Model the provider as anycast sites sharing one capacity, solve for the
fraction of queries answered, and see how capacity and retries change it.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

network = csk.network

# %%
# Five sites under attack
# -----------------------

base = network.ddos_capacity(sites=5, retries=3)
assert base.served < 0.5 < base.resolved
assert base.retry_multiplier > 2
print(f"served {base.served:.2f}, resolved {base.resolved:.2f}, need {base.sites_needed} sites")

# %%
# Capacity and retries
# --------------------
# More sites end the outage. More retries help each lookup a little, but
# roughly double the legitimate load.

sites = list(range(1, 16))
served = [network.ddos_capacity(sites=m).resolved for m in sites]
assert served[base.sites_needed - 1] == 1.0
retries = list(range(6))
by_retry = [network.ddos_capacity(retries=r) for r in retries]

fig, axes = plt.subplots(1, 2, figsize=(11, 3.8))
axes[0].plot(sites, served, "o-", color="#2563eb")
axes[0].set(xlabel="anycast sites", ylabel="lookups resolved", ylim=(0, 1.05))
axes[1].plot(retries, [r.resolved for r in by_retry], "o-", label="lookups resolved")
axes[1].plot(retries, [r.served for r in by_retry], "s-", label="queries answered")
axes[1].set(xlabel="resolver retries", ylim=(0, 1.05))
axes[1].legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# With retries switched off, the fraction answered has a closed form. Derive
# it and check it against
# :func:`~cybersecuritykit.network.systems.ddos.ddos_capacity` for the default loads.
#
# A worked solution is in :doc:`/exercises/network`.
