r"""
Forrest's sense of self for Unix processes (1996)
=================================================

Stephanie Forrest, Steven Hofmeyr, Anil Somayaji and Thomas Longstaff asked
what an immune system would treat as "self" for a program. Their answer was
short sequences of the system calls it makes: a privileged daemon runs the
same code paths again and again, so a database of its length-:math:`k`
windows from normal runs is small and stable, while an exploit that hijacks
the process makes calls the code never makes in that order. The mismatch
rate of a new trace against the database is the anomaly signal.

Train on normal runs of a toy daemon and score fresh normal runs against
one whose request handler is exploited.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.detection import visualizers

detection = csk.detection

# %%
# Normal behaviour
# ----------------
# Twenty runs of the daemon serving eight requests each.

normal = [detection.syscall_trace(8, seed=s) for s in range(20)]
model = detection.ngram_model(normal, n=6)
print(f"{len(model)} entries from {sum(len(t.calls) for t in normal)} calls")
fresh = [detection.syscall_trace(8, seed=100 + s) for s in range(30)]
attacks = [detection.syscall_trace(8, exploited=True, seed=200 + s) for s in range(10)]
assert all(detection.ngram_score(model, t).mismatches == 0 for t in fresh)
assert all(detection.ngram_score(model, t).mismatches > 0 for t in attacks)

# %%
# Lookahead pairs or whole windows
# --------------------------------
# The 1996 paper stored, for each call, the calls seen 1 to 5 positions
# later; later work stored the whole six-call windows. Compare the two.

for method in detection.NGRAM_METHODS:
    m = detection.ngram_model(normal, n=6, method=method)
    highest = max(detection.ngram_score(m, t).rate for t in attacks)
    print(f"{method:>9}: database {len(m)}, highest attack mismatch rate {highest:.3f}")

traces = fresh + attacks
scores = [detection.ngram_score(model, t).rate for t in traces]
labels = [t.label != "normal" for t in traces]
fig, ax = plt.subplots(figsize=(6, 3.5))
visualizers.plot_scores(scores, labels, threshold=0.0, bins=10, ax=ax)
ax.set(xlabel="mismatch rate", title="Six-call windows against the daemon's self")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Train with only two normal runs. Do fresh normal runs still score zero?
# How many training runs does the model need before false alarms vanish?
#
# A worked solution is in :doc:`/exercises/detection`.
