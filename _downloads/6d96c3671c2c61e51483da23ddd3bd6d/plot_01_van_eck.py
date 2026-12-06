r"""
Van Eck's electromagnetic eavesdropping on video displays (1985)
================================================================

A cathode-ray monitor draws the picture one line at a time, and its video
signal radiates. Wim van Eck showed with cheap equipment that the radiation
can be received at a distance and turned back into the picture. The receiver
only has to find the line period, here from the autocorrelation of the
signal, and stack the samples row by row.

Rebuild a simulated screen from its noisy emanation.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.sidechannel.visualizers import plot_emanation

# %%
# The screen
# ----------
# A 9-by-26 bitmap of the letters "HI", drawn with 8 blanking samples per
# line and received with noise as strong as the signal.

glyphs = [
    "..........................",
    "..#....#...######.........",
    "..#....#.....##...........",
    "..#....#.....##...........",
    "..######.....##...........",
    "..#....#.....##...........",
    "..#....#.....##...........",
    "..#....#...######.........",
    "..........................",
]
image = [[float(c == "#") for c in row] for row in glyphs]
signal = csk.sidechannel.raster_emanation(image, frames=32, blanking=8, noise=1.0, seed=2)

# %%
# Reconstruction
# --------------

result = csk.sidechannel.van_eck_reconstruct(signal, rows=len(image))
print(f"line period {result.line_period} samples")
assert result.line_period == len(image[0]) + 8

fig, ax = plt.subplots(figsize=(7, 3))
plot_emanation(result, ax=ax, title="Rebuilt from 32 noisy frames")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Average fewer frames. From how many frames on can you still read the
# letters, and when does the line period itself go wrong?
#
# A worked solution is in :doc:`/exercises/sidechannel`.
