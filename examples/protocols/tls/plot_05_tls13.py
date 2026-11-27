r"""
A handshake designed with its proofs (TLS 1.3, 2018)
====================================================

TLS 1.3 (RFC 8446) removed what twenty years of attacks had exploited:
renegotiation, RSA key transport, static and export Diffie-Hellman, and
unauthenticated negotiation. Every key is ephemeral, every secret is derived
through HKDF from the transcript hash, the server signs the whole transcript
in CertificateVerify, and a server pushed down to TLS 1.2 writes a sentinel
into its random that a TLS 1.3 client checks. The design was analysed with
Tamarin, ProVerif and computational proofs before it was standardized.

Run a clean handshake and the two attacks the design anticipates.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.protocols.visualizers import plot_sequence_diagram

# %%
# A clean handshake
# -----------------

ok = csk.protocols.tls13_handshake(seed=1)
assert ok.completed and ok.client_secret == ok.server_secret
print("version:", ok.version, "secret:", ok.client_secret.hex()[:16], "...")

# %%
# The attacks
# -----------
# Stripping TLS 1.3 from the hello trips the downgrade sentinel; swapping the
# server's key share breaks the signature over the transcript.

runs = {a: csk.protocols.tls13_handshake(a, seed=1) for a in csk.protocols.TLS13_ATTACKS}
for attack, run in runs.items():
    print(f"{attack:9s} completed={run.completed} detected={run.detected}")
assert runs["downgrade"].detected == "downgrade sentinel"
assert runs["key_share"].detected == "CertificateVerify"

fig, axes = plt.subplots(1, 3, figsize=(15, 4.5))
for ax, (attack, run) in zip(axes, runs.items(), strict=True):
    plot_sequence_diagram(run.transcript, ax=ax, title=f"attack = {attack!r}")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Run the clean handshake with two seeds. Are the application secrets
# different? Which TLS 1.3 property does that reflect?
#
# A worked solution is in :doc:`/exercises/protocols`.
