"""Regenerate the homepage's per-subpackage teaser figures.

    python docs/make_readme_subpackage_figures.py                    # all subpackages
    python docs/make_readme_subpackage_figures.py classical malware  # just these
    python docs/make_readme_subpackage_figures.py --dump DIR plot_01_al_kindi  # one example

Each teaser is three panels side by side, each cropped from a figure that a gallery
example draws, so every panel on the homepage is reproduced by a gallery experiment.
The examples run headless (Agg) in a fresh namespace; each takes under 30 s.
Writes docs/source/_static/images/readme_<subpackage>.png, and readme_hero.png from
HERO.
"""

from __future__ import annotations

import io
import os
import runpy
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
OUT_DIR = Path(__file__).resolve().parent / "source" / "_static" / "images"

# subpackage -> three (example stem, figure number, axes index) panels.
PANELS: dict[str, list[tuple[str, int, int]]] = {
    "classical": [
        ("plot_01_al_kindi", 0, 0),
        ("plot_02_index_of_coincidence", 0, 0),
        ("plot_01_hill_climbing", 0, 0),
    ],
    "symmetric": [
        ("plot_01_shannon_spn", 0, 1),
        ("plot_07_modes_ecb_penguin", 0, 1),
        ("plot_18_sweet32", 0, 0),
    ],
    "pqc": [
        ("plot_02_shor_period_finding", 0, 0),
        ("plot_03_grover_search", 0, 0),
        ("plot_01_lll_reduction", 0, 0),
    ],
    "protocols": [
        ("plot_01_needham_schroeder", 0, 0),
        ("plot_02_bleichenbacher", 0, 0),
        ("plot_02_double_ratchet", 0, 0),
    ],
    "auth": [
        ("plot_14_chap_challenge_response", 0, 0),
        ("plot_03_argon2_memory_hardness", 0, 0),
        ("plot_17_daugman_iris_codes", 0, 1),
    ],
    "access": [
        ("plot_02_lampson_access_matrix", 0, 0),
        ("plot_04_bell_lapadula", 0, 0),
        ("plot_14_ferraiolo_kuhn_rbac", 0, 0),
    ],
    "software": [
        ("plot_05_aleph_one_stack_smashing", 0, 0),
        ("plot_16_afl_coverage_fuzzing", 0, 0),
        ("plot_11_pax_aslr", 0, 0),
    ],
    "sidechannel": [
        ("plot_01_kocher_timing", 0, 0),
        ("plot_02_differential_power_analysis", 0, 0),
        ("plot_04_correlation_power_analysis", 0, 0),
    ],
    "malware": [
        ("plot_03_morris_worm", 0, 0),
        ("plot_03_morris_worm", 0, 1),
        ("plot_12_moore_quarantine", 0, 0),
    ],
    "network": [
        ("plot_01_syn_cookies", 0, 1),
        ("plot_03_rossow_amplification", 0, 0),
        ("plot_02_youtube_bgp_hijack", 0, 1),
    ],
    "detection": [
        ("plot_01_roc_curves", 0, 0),
        ("plot_02_base_rate_fallacy", 0, 0),
        ("plot_03_cusum_syn_flood", 0, 0),
    ],
    "privacy": [
        ("plot_01_randomized_response", 0, 0),
        ("plot_20_laplace_mechanism", 0, 0),
        ("plot_13_membership_inference", 0, 0),
    ],
    "risk": [
        ("plot_01_gordon_loeb", 0, 0),
        ("plot_02_fair", 0, 0),
        ("plot_02_kill_chain", 0, 0),
    ],
}

HERO: list[tuple[str, int, int]] = [
    ("plot_01_al_kindi", 0, 0),
    ("plot_02_differential_power_analysis", 0, 0),
    ("plot_12_moore_quarantine", 0, 0),
]


def _find(stem: str) -> Path:
    (path,) = EXAMPLES.rglob(f"{stem}.py")
    return path


def _run(stem: str) -> list[plt.Figure]:
    """Execute one gallery example and return its open figures in creation order."""
    plt.close("all")
    path = _find(stem)
    cwd = os.getcwd()
    os.chdir(path.parent)
    try:
        runpy.run_path(str(path), run_name="__main__")
    finally:
        os.chdir(cwd)
    return [plt.figure(n) for n in plt.get_fignums()]


def _crop(fig: plt.Figure, ax_index: int, dpi: int = 150) -> np.ndarray:
    """Render one axes of ``fig`` (with its labels, title and colorbar-free) as RGBA."""
    fig.canvas.draw()
    axes = [ax for ax in fig.axes if ax.get_label() != "<colorbar>"]
    ax = axes[ax_index]
    bbox = ax.get_tightbbox(fig.canvas.get_renderer()).expanded(1.02, 1.02)
    bbox = bbox.transformed(fig.dpi_scale_trans.inverted())
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=dpi, bbox_inches=bbox)
    buf.seek(0)
    return plt.imread(buf)


def _panels(spec: list[tuple[str, int, int]]) -> list[np.ndarray]:
    cache: dict[str, list[plt.Figure]] = {}
    images = []
    for stem, fig_no, ax_index in spec:
        if stem not in cache:
            cache[stem] = _run(stem)
        images.append(_crop(cache[stem][fig_no], ax_index))
    plt.close("all")
    return images


def _strip(images: list[np.ndarray], out: Path) -> None:
    """Lay the panels side by side at the same height, like physicskit's teasers."""
    widths = [im.shape[1] / im.shape[0] for im in images]
    fig = plt.figure(figsize=(15, 15 / sum(widths) + 0.1))
    gs = fig.add_gridspec(1, len(images), width_ratios=widths, wspace=0.03)
    for k, im in enumerate(images):
        ax = fig.add_subplot(gs[k])
        ax.imshow(im, interpolation="lanczos")
        ax.set_axis_off()
    fig.subplots_adjust(left=0.005, right=0.995, top=0.995, bottom=0.005)
    fig.savefig(out, dpi=110)
    plt.close(fig)
    print(f"wrote {out}")


def dump(directory: Path, stem: str) -> None:
    """Save every axes of every figure of one example, to choose panels."""
    directory.mkdir(parents=True, exist_ok=True)
    for f, fig in enumerate(_run(stem)):
        n = len([ax for ax in fig.axes if ax.get_label() != "<colorbar>"])
        for a in range(n):
            plt.imsave(directory / f"{stem}__{f}_{a}.png", _crop(fig, a, dpi=60))
    plt.close("all")


def main(argv: list[str]) -> None:
    if argv[:1] == ["--dump"]:
        for stem in argv[2:]:
            dump(Path(argv[1]), stem)
        return
    for name in argv or [*PANELS, "hero"]:
        spec = HERO if name == "hero" else PANELS[name]
        _strip(_panels(spec), OUT_DIR / f"readme_{name}.png")


if __name__ == "__main__":
    np.seterr(all="ignore")
    main(sys.argv[1:])
