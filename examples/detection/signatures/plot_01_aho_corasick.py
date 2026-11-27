r"""
Aho and Corasick's multi-pattern automaton (1975)
=================================================

A signature engine looks for thousands of byte strings at once. Searching for
each in turn costs :math:`O(kn)` for :math:`k` patterns over :math:`n` bytes.
Alfred Aho and Margaret Corasick built the patterns into one trie with
failure links: on a mismatch the automaton follows the link to the longest
proper suffix that is still a trie prefix, so it reads each byte of the text
once and reports every match, for :math:`O(n + m + z)` work in total, with
:math:`m` the total pattern length and :math:`z` the number of matches.

Build the automaton for the classic ``he, she, his, hers`` set, then scan a
simulated HTTP stream for a handful of toy signatures.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.detection import visualizers

detection = csk.detection

# %%
# The paper's example
# -------------------
# Aho and Corasick's Figure 1 uses the keywords he, she, his and hers. On
# "ushers" the automaton reports she and he ending at byte 4 and hers at byte 6.

machine = detection.aho_corasick([b"he", b"she", b"his", b"hers"])
result = detection.aho_corasick_search(machine, b"ushers")
found = sorted((m.start, m.pattern) for m in result.matches)
assert found == [(1, b"she"), (2, b"he"), (2, b"hers")]
assert machine.states == 10
assert result.steps >= result.text_length == 6
print(f"{machine.states} states, matches {found}")

# %%
# One pass for many signatures
# ----------------------------
# The same scan, one pattern at a time with the naive search, reads the text
# once per pattern.

signatures = [b"/etc/passwd", b"cmd.exe", b"<script>", b"TOY-EXPLOIT", b"../"]
text = (
    b"GET /index.html HTTP/1.1\r\nHost: www.example.test\r\n\r\n"
    b"GET /cgi-bin/view?file=../../etc/passwd HTTP/1.1\r\nHost: www.example.test\r\n\r\n"
    b"POST /form HTTP/1.1\r\nHost: www.example.test\r\n\r\nname=<script>alert(1)</script>"
)
automaton = detection.aho_corasick(signatures)
together = detection.aho_corasick_search(automaton, text)
alone = [detection.naive_search(p, text) for p in signatures]
assert sorted(m.start for m in together.matches) == sorted(s for r in alone for s in r.starts)
assert together.steps < sum(r.steps for r in alone)
print(f"automaton: {together.steps} steps; one by one: {sum(r.steps for r in alone)} steps")

fig, ax = plt.subplots(figsize=(6, 3.5))
visualizers.plot_search_steps(
    [together, *alone], ["all five", *(p.decode() for p in signatures)], ax=ax
)
ax.set_title("Bytes examined: one automaton against five naive scans")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Add a sixth signature that is a suffix of another (say ``passwd``). How do
# the failure links make the automaton report it without reading the text
# twice?
#
# A worked solution is in :doc:`/exercises/detection`.
