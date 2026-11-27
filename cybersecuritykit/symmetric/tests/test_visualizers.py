"""Smoke tests for cybersecuritykit.symmetric.visualizers."""

import matplotlib.axes
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.symmetric.visualizers import (
    plot_avalanche,
    plot_block_pattern,
    plot_collisions,
    plot_distinguisher_advantage,
    plot_key_scores,
    plot_linear_complexity,
    plot_sbox_table,
)

sym = csk.symmetric
KEYS = (0x3A94, 0xA94D, 0x94D6, 0x4D63, 0xD63F)


def teardown_function():
    plt.close("all")


def test_avalanche_heat_map_shows_every_bit_pair():
    result = sym.avalanche(lambda b: sym.spn_encrypt(b, KEYS), 16, samples=50)
    ax = plot_avalanche(result)
    assert isinstance(ax, matplotlib.axes.Axes)
    assert ax.images[0].get_array().shape == (16, 16)
    assert ax.get_title() == f"mean {result.mean_flipped:.2f} of 16 bits flip"


def test_sbox_table_annotates_each_cell():
    table = sym.difference_distribution_table(sym.HEYS_SBOX)
    ax = plot_sbox_table(table, title="DDT")
    assert len(ax.texts) == 256
    assert ax.texts[0].get_text() == "16"
    assert ax.get_title() == "DDT"


def test_key_scores_highlight_the_true_key_only_when_given():
    result = sym.differential_attack(KEYS, pairs=300, seed=1)
    ax = plot_key_scores(result, true_key=KEYS[4] & 0x0F0F)
    assert len(ax.patches) == 257
    assert ax.get_legend() is not None
    plain = plot_key_scores(result)
    assert len(plain.patches) == 256 and plain.get_legend() is None
    assert plain.get_title() == f"best guess 0x{result.partial_key:04X} from 300 texts"


def test_linear_complexity_profile_against_half_line():
    bits = sym.lfsr_sequence([1, 0, 0, 1], [1, 0, 0, 0], 20)
    result = sym.berlekamp_massey(bits)
    ax = plot_linear_complexity(result)
    assert len(ax.lines) == 2
    assert list(ax.lines[0].get_ydata()) == list(result.profile)
    assert ax.get_title() == f"L = {result.linear_complexity}"


def test_distinguisher_advantage_has_one_bar_per_round_count():
    results = [sym.luby_rackoff_distinguisher(r, trials=20) for r in (1, 2, 3)]
    ax = plot_distinguisher_advantage(results)
    assert [p.get_height() for p in ax.patches] == [r.advantage for r in results]
    assert ax.get_ylim() == (0, 1)


def test_collisions_plot_observed_and_expected():
    cipher = sym.feistel_cipher(sym.feistel_round_keys(8, 8, seed=3), 8)
    results = [sym.sweet32_attack(cipher, b"pw", blocks=n) for n in (100, 400)]
    ax = plot_collisions(results)
    assert len(ax.lines) == 2
    assert list(ax.lines[0].get_xdata()) == [100, 400]
    assert list(ax.lines[1].get_ydata()) == [r.expected_collisions for r in results]


def test_block_pattern_colours_repeated_blocks_alike():
    data = b"A" * 16 + b"B" * 16 + b"A" * 16 + b"C" * 16 + b"xx"
    ax = plot_block_pattern(data, 16, 2)
    assert ax.images[0].get_array().tolist() == [[0, 1], [0, 2]]
    assert ax.get_title() == "3 distinct blocks of 4"


def test_plots_draw_on_a_given_axes():
    _, ax = plt.subplots()
    assert plot_block_pattern(b"A" * 32, 16, 1, ax=ax) is ax
