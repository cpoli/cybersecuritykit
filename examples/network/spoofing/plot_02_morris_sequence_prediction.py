r"""
Morris's sequence-number prediction (1985)
==========================================

4.2BSD chose each TCP initial sequence number (ISN) from a counter that grew
by 128 a second and 64 a connection. Robert T. Morris showed that an attacker
who opens one genuine connection learns the counter, and can then forge a
connection from a trusted host, acknowledging the server's SYN-ACK without
ever seeing it. The trusted host must be silenced first, or its RST resets
the forgery. RFC 1948 (1996) added a keyed hash of the connection's
addresses and ports, so the attacker's own connection reveals nothing.

Compute 4.2BSD ISNs, run the attack, and repeat it against RFC 1948.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

network = csk.network

# %%
# A predictable counter
# ---------------------

times = [0.0, 1.0, 1.0, 2.0]
connections = [0, 0, 1, 1]
isns = [
    network.initial_sequence_number("bsd42", time=t, connections=c)
    for t, c in zip(times, connections, strict=True)
]
assert isns == [0, 128, 192, 320]
print("4.2BSD ISNs:", isns)

# %%
# The attack, with and without the defence
# ----------------------------------------

attacks = {scheme: network.sequence_prediction(scheme, seed=1) for scheme in network.ISN_SCHEMES}
assert attacks["bsd42"].success
assert not attacks["rfc1948"].success
loud = network.sequence_prediction("bsd42", silence_trusted=False, seed=1)
assert loud.reason == "reset by trusted host"
for scheme, result in attacks.items():
    print(f"{scheme}: {result.reason} after {result.guesses_used} guesses")

fig, ax = plt.subplots(figsize=(7, 3.5))
for (scheme, result), colour in zip(attacks.items(), ("#dc2626", "#2563eb"), strict=True):
    offsets = [p - result.actual for p in result.predictions]
    ax.plot(range(1, len(offsets) + 1), offsets, "o-", color=colour, label=scheme)
ax.axhline(0, color="black", linewidth=0.8)
ax.set_yscale("symlog", linthresh=256)
ax.set(xlabel="guess", ylabel="guess - real ISN", title="Blind guesses at the server's ISN")
ax.legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# The attacker's probe and the forged SYN are one second and one connection
# apart. List the ISNs a 4.2BSD server could have chosen if up to two other
# clients connected in between, and say how many guesses that costs.
#
# A worked solution is in :doc:`/exercises/network`.
