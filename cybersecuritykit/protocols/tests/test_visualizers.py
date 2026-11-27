"""Smoke tests for cybersecuritykit.protocols.visualizers."""

import matplotlib.axes
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.protocols.visualizers import (
    plot_interval_narrowing,
    plot_knowledge_growth,
    plot_nonce_reuse,
    plot_ratchet_compromise,
    plot_sequence_diagram,
)

protocols = csk.protocols


def teardown_function():
    plt.close("all")


def test_sequence_diagram_draws_one_lifeline_per_participant():
    result = protocols.tls13_handshake("key_share", seed=1)
    ax = plot_sequence_diagram(result.transcript, title="TLS 1.3")
    assert isinstance(ax, matplotlib.axes.Axes)
    assert len(ax.lines) == 3 + 1  # C, S, M lifelines and the client's abort marker
    assert ax.get_title() == "TLS 1.3"
    arrows = [t for t in ax.texts if getattr(t, "arrow_patch", None) is not None]
    assert len(arrows) == len(result.transcript) - 1


def test_sequence_diagram_colours_masquerading_attackers_and_wraps_long_labels():
    ax = plot_sequence_diagram(protocols.reflection_attack().transcript)
    heads = {t.get_text(): t.get_color() for t in ax.texts if t.get_fontweight() == "bold"}
    assert heads["M(B)"] == "#dc2626" and heads["A"] == "#2563eb"
    long = protocols.ssl_negotiate(version=2).transcript
    labels = [t.get_text() for t in plot_sequence_diagram(long).texts if t.get_text()[:1].isdigit()]
    assert "\n" in labels[0] and all(len(line) <= 48 for s in labels for line in s.split("\n"))


def test_sequence_diagram_reuses_given_axes_and_handles_empty_transcripts():
    _, given = plt.subplots()
    assert plot_sequence_diagram((), ax=given) is given
    assert len(given.lines) == 0


def test_interval_narrowing_plots_every_step():
    keys = protocols.rsa_keygen(96, seed=0)
    c = protocols.pkcs1_encrypt(keys.public, b"!")
    result = protocols.bleichenbacher_attack(
        keys.public, c, lambda x: protocols.pkcs1_conforming(keys.private, x)
    )
    ax = plot_interval_narrowing(result)
    assert len(ax.lines[0].get_xdata()) == len(result.interval_bits)
    assert ax.get_title() == f"{result.queries} oracle queries"


def test_knowledge_growth_titles_the_verdict():
    atom, enc, pk, sk = (
        protocols.Atom,
        protocols.Encrypted,
        protocols.PublicKey,
        protocols.PrivateKey,
    )
    leaked = protocols.dolev_yao({enc(atom("K"), pk("I")), sk("I")}, atom("K"))
    safe = protocols.dolev_yao({enc(atom("K"), pk("B"))}, atom("K"))
    _, given = plt.subplots()
    assert plot_knowledge_growth(leaked, ax=given) is given
    assert given.get_title() == "target derivable"
    assert plot_knowledge_growth(safe).get_title() == "target not derivable"


def test_ratchet_compromise_colours_one_bar_per_message():
    result = protocols.ratchet_compromise("AABBBAAB", 3, seed=1)
    ax = plot_ratchet_compromise(result)
    assert len(ax.patches) == 8
    red = [p for p in ax.patches if p.get_facecolor()[:3] == (220 / 255, 38 / 255, 38 / 255)]
    assert len(red) == sum(result.decryptable)


def test_nonce_reuse_marks_colliding_frames():
    ax = plot_nonce_reuse(protocols.krack_attack())
    assert [p.get_height() for p in ax.patches] == [1, 2, 1, 2]
    assert ax.get_title() == "vulnerable: 2 reused nonce pairs"
    assert plot_nonce_reuse(protocols.krack_attack(patched=True)).get_title() == (
        "patched: 0 reused nonce pairs"
    )
