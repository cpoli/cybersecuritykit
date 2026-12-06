r"""
Polygraph's signatures for polymorphic worms (2005)
===================================================

A polymorphic worm re-encodes itself in every copy, so no single long string
is shared by all of them, and the longest-substring signatures of earlier
systems missed it. James Newsome, Brad Karp and Dawn Song observed that an
exploit still needs some invariant bytes, such as a protocol framing or a
return address, to work. Polygraph extracts every token shared by the
suspicious samples and builds three signature classes from them: the
single longest token, a conjunction (all tokens, in any order) and a token
subsequence (all tokens, in order). A signature is scored by its false
negatives on the worms and its false positives on benign traffic.

Learn all three signature kinds from ten toy worm samples and test them on
fresh copies and benign requests.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

detection = csk.detection

# %%
# Ten copies of a toy worm
# ------------------------
# Each copy has a random filler, but keeps the request framing and two
# 4-byte invariants.

worms = detection.polymorphic_worm(10, seed=1)
assert len(set(worms)) == 10
benign = [
    b"GET /%s HTTP/1.1\r\nHost: www.example.test\r\n\r\n" % page
    for page in (b"index.html", b"news", b"about", b"toy.cgi?q=weather", b"style.css")
]
tokens = detection.extract_tokens(worms)
assert b"\xde\xad\xbe\xef" in b"".join(tokens) and b"\x13\x37\x13\x37" in b"".join(tokens)
print(f"{len(tokens)} shared tokens, longest {max(map(len, tokens))} bytes")

# %%
# Three signature classes
# -----------------------
# Score each signature on twenty fresh worm copies it never saw.

fresh = detection.polymorphic_worm(20, seed=2)
signatures = {
    kind: detection.polygraph_signature(worms, benign, kind=kind)
    for kind in detection.SIGNATURE_KINDS
}
caught = {
    kind: sum(detection.signature_matches(kind, s.tokens, w) for w in fresh) / len(fresh)
    for kind, s in signatures.items()
}
for kind, s in signatures.items():
    print(
        f"{kind:>12}: {len(s.tokens)} tokens, "
        f"FN {s.false_negatives:.2f}, FP {s.false_positives:.2f}"
    )
assert all(s.false_negatives == 0.0 for s in signatures.values())
assert signatures["conjunction"].false_positives == 0.0
assert caught["conjunction"] == caught["subsequence"] == 1.0

fig, ax = plt.subplots(figsize=(6, 3.5))
kinds = list(signatures)
ax.bar(kinds, [len(signatures[k].tokens) for k in kinds], color=["#f59e0b", "#2563eb", "#16a34a"])
ax.set(ylabel="tokens in signature", title="Polygraph signatures from ten worm copies")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Add a benign upload whose body happens to end with the worm's longest
# token, ``\x13\x37\x13\x37 HTTP/1.1`` and the Host header. Which signature
# class gains false positives, and why do the other two keep none?
#
# A worked solution is in :doc:`/exercises/detection`.
