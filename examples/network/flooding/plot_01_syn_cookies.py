r"""
SYN flooding and SYN cookies (Bernstein, 1996)
==============================================

A listening TCP stack holds a backlog slot for each half-open connection
until the client's ACK arrives or a timeout expires. A flood of SYNs from
spoofed, silent sources fills the backlog, and genuine clients are turned
away; the New York ISP Panix went down this way in September 1996. Dan
Bernstein's answer was to keep no state once the backlog is full: encode the
connection in the server's own initial sequence number, a *cookie*, and
rebuild it from the client's ACK.

Make and check a cookie, then flood a server with and without cookies.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.network import visualizers

network = csk.network

# %%
# A cookie
# --------
# The client acknowledges cookie + 1. The server checks the keyed hash and
# reads the MSS back; a stale or altered ACK fails.

secret = b"demo secret"
four_tuple = ("192.0.2.10", 40000, "203.0.113.10", 80)
cookie = network.syn_cookie(secret, four_tuple, mss=1460, time=10.0)
assert network.check_syn_cookie(secret, four_tuple, cookie + 1, time=20.0) == 1460
assert network.check_syn_cookie(secret, four_tuple, cookie + 2, time=20.0) is None
assert network.check_syn_cookie(secret, four_tuple, cookie + 1, time=200.0) is None
print(f"cookie {cookie:#010x}")

# %%
# The flood
# ---------

rates = [25, 50, 100, 200, 400]
plain = [network.syn_flood(attack_rate=r, seed=1).success_rate for r in rates]
cookies = [network.syn_flood(attack_rate=r, syncookies=True, seed=1).success_rate for r in rates]
assert max(plain) < 0.2
assert min(cookies) == 1.0

fig, axes = plt.subplots(1, 2, figsize=(11, 3.8))
axes[0].plot(rates, plain, "o-", color="#dc2626", label="backlog only")
axes[0].plot(rates, cookies, "s-", color="#16a34a", label="SYN cookies")
axes[0].set(xscale="log", xlabel="attack SYNs per second", ylabel="genuine clients served")
axes[0].legend()
trace = network.merge_traffic(
    network.benign_traffic(5.0, 10.0, seed=1),
    network.syn_flood_traffic("203.0.113.10", start=1.0, duration=3.0, rate=60.0, seed=1),
)
visualizers.plot_traffic(trace, bin_width=0.5, ax=axes[1])
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# The timestamp field is 5 bits of 64-second periods. How old can an ACK be
# before :func:`~cybersecuritykit.network.systems.synflood.check_syn_cookie` must reject it,
# and what does the wrap-around at 32 periods let an attacker do?
#
# A worked solution is in :doc:`/exercises/network`.
