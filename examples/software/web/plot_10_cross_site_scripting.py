r"""
Cross-site scripting (CERT CA-2000-02, 2000)
============================================

CERT advisory CA-2000-02 (February 2000), "Malicious HTML Tags Embedded in
Client Web Requests", described pages that echo a request's text into the
HTML they return. A link whose search term is a ``<script>`` element makes
the trusted site serve the attacker's script, which then runs with the
site's cookies; the advisory notes the problem "has also been described as
'cross-site' scripting". The fix is output encoding: every value is escaped
before it enters the page, so the five characters that change HTML
structure become entities,

.. math::

   \texttt{<} \mapsto \texttt{\&lt;},\quad
   \texttt{>} \mapsto \texttt{\&gt;},\quad
   \texttt{\&} \mapsto \texttt{\&amp;},\quad
   \texttt{"} \mapsto \texttt{\&quot;},\quad
   \texttt{'} \mapsto \texttt{\&\#x27;}.

The toy page is a search page on ``shop.example.test``; the toy browser only
lists the script bodies it would run.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

sw = csk.software

# %%
# An honest search
# ----------------

honest = sw.reflected_xss("blue shoes")
print(honest.page)
assert honest.injected == ()

# %%
# A link with a script in the search term
# ---------------------------------------

attack = sw.reflected_xss()
print(attack.page)
print("scripts:", attack.scripts)
assert attack.injected == ("steal(document.cookie)",)

# %%
# Escaping the output
# -------------------

fixed = sw.reflected_xss(autoescape=True)
print(fixed.page)
assert fixed.injected == ()
assert sw.escape_html("<script>") == "&lt;script&gt;"

payloads = [
    "blue shoes",
    "<script>steal(document.cookie)</script>",
    "<SCRIPT>a()</SCRIPT><script>b()</script>",
]
raw = [len(sw.reflected_xss(p).injected) for p in payloads]
escaped = [len(sw.reflected_xss(p, autoescape=True).injected) for p in payloads]
assert raw == [0, 1, 2] and escaped == [0, 0, 0]

fig, ax = plt.subplots(figsize=(8, 3.5))
xs = range(len(payloads))
ax.bar([x - 0.2 for x in xs], raw, width=0.4, label="echoed as is")
ax.bar([x + 0.2 for x in xs], escaped, width=0.4, label="escaped")
ax.set_xticks(list(xs), ["plain text", "one script", "two scripts"])
ax.set_ylabel("injected scripts run")
ax.set_title("Reflected XSS on the toy search page")
ax.legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Escaping text is not enough everywhere. Render ``<a href="{{ url }}">`` with
# ``autoescape=True`` and the value ``javascript:steal()``: does escaping
# stop it, and what check would?
#
# A worked solution is in :doc:`/exercises/software`.
