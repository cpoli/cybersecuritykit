"""Regenerate the README hero figure: python docs/make_readme_figure.py

Writes docs/source/_static/images/readme_hero.png, which README.md embeds by
its raw.githubusercontent.com URL so it also renders on PyPI.
"""

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.classical.visualizers import plot_letter_frequencies
from cybersecuritykit.malware.visualizers import plot_epidemic_curves
from cybersecuritykit.sidechannel.visualizers import plot_key_rank

OUT = Path(__file__).parent / "source" / "_static" / "images" / "readme_hero.png"

fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(15, 4.6), constrained_layout=True)

ciphertext = csk.classical.shift_encrypt(
    "the scribe sat down at the long table with a candle and a sheet of clean paper and "
    "began to count the letters one by one until the shape of the language showed through",
    3,
)
plot_letter_frequencies(ciphertext, ax=ax1)
ax1.set_title("al-Kindi (c. 850): a Caesar shift keeps English's shape")

key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
traces = csk.sidechannel.aes_power_traces(key, 600, noise=1.0, seed=1)
counts = [10, 20, 40, 80, 160, 320, 600]
for attack, label in ((csk.sidechannel.cpa_attack, "CPA"), (csk.sidechannel.dpa_attack, "DPA")):
    ranks = [attack(traces.head(n), 0).rank(key[0]) for n in counts]
    plot_key_rank(counts, ranks, ax=ax2, label=label)
ax2.set_title("Kocher et al. (1999): an AES key byte from power traces")

content = csk.malware.quarantine_worm(1.8, 2.0, 1.0, duration=30, strategy="content")
address = csk.malware.quarantine_worm(1.8, 2.0, 1.0, duration=30, strategy="address")
plot_epidemic_curves(
    {"content filtering": content.infected, "address blacklisting": address.infected},
    times=content.times,
    ax=ax3,
    title="Moore et al. (2003): worm containment as an epidemic",
)
ax3.set_xlabel("hours")

fig.savefig(OUT, dpi=110)
print(f"wrote {OUT}")
