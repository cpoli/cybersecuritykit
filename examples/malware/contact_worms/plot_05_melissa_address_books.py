r"""
Address-book spreading (Melissa, 1999)
======================================

The Melissa macro virus of March 1999 mailed itself to the first 50 entries of
each victim's Outlook address book. Mail servers buckled under the volume
within a day. Melissa needed a person to open the attachment, so its spread is
a branching process on the address-book graph. Each new victim sends :math:`b`
messages, each opened with probability :math:`q`, so the worm takes off when

.. math::

   R_0 = q\,b > 1.

Address books here are a directed :class:`~cybersecuritykit.malware.core.base.ContactGraph`.
Mailboxes are integers, and a "message" is a counter.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.malware.visualizers import plot_epidemic_curves

malware = csk.malware

# %%
# Fifty addresses per book
# ------------------------
# On 2000 mailboxes with 50-entry books, :math:`R_0 = 50q`. At :math:`q = 0.02`
# the worm is at the threshold and fizzles; at :math:`q = 0.05` it reaches
# most mailboxes.

books = malware.address_book_graph(2000, 50, seed=1)
curves = {}
runs = {}
for q in (0.02, 0.05, 0.2):
    runs[q] = malware.email_worm(books, open_probability=q, steps=30, seed=1)
    curves[f"q = {q} (R0 = {50 * q:g})"] = [i / 2000 for i in runs[q].infected]
    print(f"q = {q}: {runs[q].infected[-1]} mailboxes, {runs[q].emails[-1]:,} emails")
assert runs[0.02].infected[-1] < 50
assert runs[0.05].infected[-1] > 1500 and runs[0.2].infected[-1] == 2000

# %%
# The cost was the mail itself
# ----------------------------
# Each infected mailbox sends 50 messages once, so the volume is 50 times the
# number of victims.

assert all(r.emails[-1] == 50 * r.infected[-1] for r in runs.values())

ax = plot_epidemic_curves(curves, title="Melissa on 2000 address books")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Shrink the books to 10 entries and find the smallest open probability at
# which the worm still reaches half the mailboxes. Compare it with
# :math:`R_0 = 1`.
#
# A worked solution is in :doc:`/exercises/malware`.
