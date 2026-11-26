"""Needham-Schroeder shared-key protocol and the Denning-Sacco replay."""

import pytest

import cybersecuritykit as csk
from cybersecuritykit.protocols.utils import open_box, unpack

protocols = csk.protocols


def test_honest_run_completes_in_five_messages():
    run = protocols.needham_schroeder(seed=1)
    assert run.completed
    assert run.timestamp is None
    assert [(m.sender, m.receiver) for m in run.transcript] == [
        ("A", "S"),
        ("S", "A"),
        ("A", "B"),
        ("B", "A"),
        ("A", "B"),
    ]
    key, name = unpack(open_box(run.bob_key, run.ticket))
    assert key == run.session_key and name == b"A"
    assert len({run.alice_key, run.bob_key, run.session_key}) == 3


def test_runs_are_reproducible_per_seed():
    assert protocols.needham_schroeder(seed=2) == protocols.needham_schroeder(seed=2)
    assert protocols.needham_schroeder(seed=2) != protocols.needham_schroeder(seed=3)


def test_old_ticket_and_leaked_key_fool_bob():
    old = protocols.needham_schroeder(seed=1)
    replay = protocols.denning_sacco_replay(old, now=10_000)
    assert replay.accepted
    assert "compromised" in replay.reason
    assert replay.transcript[0].sender == "M" and replay.transcript[0].label.endswith("Kbs")


def test_timestamps_reject_a_stale_ticket():
    old = protocols.needham_schroeder(timestamps=True, now=100, seed=1)
    assert old.timestamp == 100
    key, name, stamp = unpack(open_box(old.bob_key, old.ticket))
    assert int.from_bytes(stamp, "big") == 100
    replay = protocols.denning_sacco_replay(old, now=10_000)
    assert not replay.accepted and replay.reason == "stale timestamp"
    assert len(replay.transcript) == 1


def test_a_replay_inside_the_window_still_works():
    old = protocols.needham_schroeder(timestamps=True, now=100, seed=1)
    assert protocols.denning_sacco_replay(old, now=150, window=60).accepted
    assert not protocols.denning_sacco_replay(old, now=161, window=60).accepted
    with pytest.raises(ValueError):
        protocols.denning_sacco_replay(old, now=-1)
