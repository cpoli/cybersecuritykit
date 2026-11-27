r"""
Tickets, authenticators and clocks (Kerberos, 1988)
===================================================

MIT's Project Athena built Kerberos on Needham-Schroeder with Denning and
Sacco's timestamps. A user types her password once: the authentication
server (AS) issues a ticket-granting ticket (TGT), the ticket-granting server
(TGS) exchanges it for a ticket to each service, and every request to a
service carries a fresh *authenticator*, a timestamp sealed under the
session key. Services reject tickets that have expired, authenticators
outside the allowed clock skew, and authenticators they have seen before.

Log in, use a ticket, and run a set of replayed and late requests past the
service.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.protocols.visualizers import plot_sequence_diagram

# %%
# Logging in
# ----------
# The realm is ``EXAMPLE.TEST`` with a one-hour ticket lifetime and a
# five-minute clock skew. A wrong password does not decrypt the AS reply.

realm = csk.protocols.kerberos_realm({"alice": "correct horse"}, ["files"], seed=1)
login = csk.protocols.kerberos_login(realm, "alice", "correct horse", "files", now=0)
assert login.granted
assert not csk.protocols.kerberos_login(realm, "alice", "guess", "files", now=0).granted
print(realm.name, realm.lifetime, realm.skew)

# %%
# What the service accepts
# ------------------------
# Each arrival is ``(time at the service, request)``. A replayed
# authenticator, a stale one and an expired ticket are all refused.

ticket = login.ticket
request = csk.protocols.kerberos_ap_request(ticket, now=10)
arrivals = [
    (11, request),
    (12, request),
    (400, csk.protocols.kerberos_ap_request(ticket, now=400)),
    (700, request),
    (4000, csk.protocols.kerberos_ap_request(ticket, now=4000)),
]
verdicts = csk.protocols.kerberos_serve(realm, "files", arrivals)
for (t, _), verdict in zip(arrivals, verdicts, strict=True):
    print(f"t = {t:4d}: {verdict.reason}")
assert [v.reason for v in verdicts] == [
    "accepted",
    "replayed authenticator",
    "accepted",
    "clock skew",
    "expired ticket",
]

fig, axes = plt.subplots(1, 2, figsize=(12, 4))
plot_sequence_diagram(login.transcript, ax=axes[0], title="AS and TGS exchanges")
colours = ["#16a34a" if v.accepted else "#dc2626" for v in verdicts]
axes[1].scatter([t for t, _ in arrivals], range(len(verdicts)), c=colours, s=60, zorder=3)
axes[1].axvline(realm.lifetime, color="#94a3b8", ls="--", label="ticket expires")
axes[1].set_xscale("log")
axes[1].set_yticks(range(len(verdicts)), [v.reason for v in verdicts])
axes[1].invert_yaxis()
axes[1].set(xlabel="arrival time at the service (s, log scale)", title="Service verdicts")
axes[1].legend(loc="lower left")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Kerberos 4 derived the user's key from the password alone. Why does that
# let an eavesdropper on the AS exchange guess passwords offline, and which
# example in this gallery shows a protocol that does not?
#
# A worked solution is in :doc:`/exercises/protocols`.
