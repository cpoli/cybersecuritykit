r"""
Boyer and Moore's right-to-left string search (1977)
====================================================

Robert Boyer and J Strother Moore compared the pattern with the text from
its last byte backwards. A mismatch on a byte that does not occur in the
pattern lets the whole pattern jump past it, so a search can skip most of
the text. Two tables set the shift: the bad-character rule aligns the
mismatched text byte with its rightmost occurrence in the pattern, and the
good-suffix rule aligns the part already matched with its next occurrence.
The longer the pattern, the fewer bytes are read, about :math:`n/m` for a
pattern of length :math:`m`.

Search the paper's own example, then count bytes examined as the signature
grows.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.detection import visualizers

detection = csk.detection

# %%
# The paper's example
# -------------------
# Boyer and Moore search for EXAMPLE in "HERE IS A SIMPLE EXAMPLE".

text = b"HERE IS A SIMPLE EXAMPLE"
naive = detection.naive_search(b"EXAMPLE", text)
fast = detection.boyer_moore(b"EXAMPLE", text)
assert fast.starts == naive.starts == (17,)
assert fast.steps < len(text) < naive.steps
print(f"Boyer-Moore read {fast.steps} bytes, the naive search {naive.steps}")
assert detection.bad_character_table(b"EXAMPLE")[ord("E")] == 6

# %%
# Longer patterns, bigger jumps
# -----------------------------
# Search a simulated log for signatures of growing length. The naive count
# stays near the text length; Boyer-Moore's falls roughly as n/m.

log = b"".join(
    b"GET /static/img%03d.png HTTP/1.1\r\nHost: cdn.example.test\r\n\r\n" % i for i in range(40)
)
log += b"GET /cgi-bin/TOY-EXPLOIT-PAYLOAD-0001 HTTP/1.1\r\n"
patterns = [b"TOY", b"TOY-EXP", b"TOY-EXPLOIT", b"TOY-EXPLOIT-PAYLOAD"]
runs = [detection.boyer_moore(p, log) for p in patterns]
assert all(
    r.starts == detection.naive_search(p, log).starts for p, r in zip(patterns, runs, strict=True)
)
steps = [r.steps for r in runs]
assert steps == sorted(steps, reverse=True)
assert steps[-1] < len(log) / 5
for p, s in zip(patterns, steps, strict=True):
    print(f"{p.decode():>20}: {s} of {len(log)} bytes")

fig, ax = plt.subplots(figsize=(6, 3.5))
visualizers.plot_search_steps(runs, [f"m={len(p)}" for p in patterns], ax=ax)
ax.set_title("Boyer-Moore on a toy web log")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Construct a text and pattern on which Boyer-Moore must examine almost every
# byte. Which rule fails to give a long shift there?
#
# A worked solution is in :doc:`/exercises/detection`.
