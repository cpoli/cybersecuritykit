r"""
Replaying an old session key (Denning and Sacco, 1981)
======================================================

Dorothy Denning and Giovanni Sacco noticed that Bob, in Needham-Schroeder,
accepts any ticket the server once sealed for him. An attacker who records a
run and, perhaps years later, learns that run's session key can replay the
ticket and answer Bob's nonce challenge herself. Bob then shares a "fresh"
session with someone he believes is Alice.

Their fix puts the server's clock time in the ticket. Bob accepts a ticket
only within a window of the time it was issued, which needs loosely
synchronized clocks; that assumption carried over into Kerberos.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.protocols.visualizers import plot_sequence_diagram

# %%
# Replaying an unstamped ticket a day later
# -----------------------------------------

old = csk.protocols.needham_schroeder(seed=1)
replay = csk.protocols.denning_sacco_replay(old, now=86_400)
print(replay.reason)
assert replay.accepted

# %%
# A timestamp closes the window
# -----------------------------
# The same replay against a stamped ticket fails once more than ``window``
# seconds have passed.

stamped = csk.protocols.needham_schroeder(timestamps=True, seed=1)
late = csk.protocols.denning_sacco_replay(stamped, now=86_400)
assert not late.accepted and late.reason == "stale timestamp"

delays = list(range(0, 121, 5))
accepted = [csk.protocols.denning_sacco_replay(stamped, now=d).accepted for d in delays]
assert accepted[delays.index(60)] and not accepted[delays.index(65)]

fig, axes = plt.subplots(1, 2, figsize=(12, 4))
plot_sequence_diagram(replay.transcript, ax=axes[0], title="Replay of a recorded ticket")
axes[1].step(delays, accepted, where="post", color="#2563eb")
axes[1].axvline(60, color="#94a3b8", ls="--", label="window = 60 s")
axes[1].set(
    xlabel="seconds since the ticket was issued",
    ylabel="replay accepted",
    yticks=[0, 1],
    yticklabels=["no", "yes"],
    title="With a timestamp",
)
axes[1].legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Shrink the window to 10 seconds. What is the last delay at which the
# replay still succeeds, and what does a small window demand of the clocks?
#
# A worked solution is in :doc:`/exercises/protocols`.
