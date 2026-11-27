"""Key reinstallation in the WPA2 four-way handshake."""

import pytest

import cybersecuritykit as csk

protocols = csk.protocols


def test_replayed_message_3_resets_the_packet_number():
    result = protocols.krack_attack(seed=5)
    assert not result.patched
    assert result.nonces == (1, 2, 1, 2)
    assert result.reused == ((0, 2), (1, 3))
    assert result.recovered == b"POST /login.test password=correct-horse!"
    assert any("reinstall" in m.label for m in result.transcript)


def test_patched_client_never_reuses_a_nonce():
    result = protocols.krack_attack(patched=True, seed=5)
    assert result.nonces == (1, 2, 3, 4)
    assert result.reused == () and result.recovered is None
    assert any("ignored" in m.label for m in result.transcript)


def test_reinstallation_timing_decides_which_frames_collide():
    frames = [bytes([i]) * 8 for i in range(5)]
    late = protocols.krack_attack(frames, reinstall_after=3)
    assert late.nonces == (1, 2, 3, 1, 2)
    assert late.reused == ((0, 3), (1, 4))
    assert late.recovered == frames[3]
    first = protocols.krack_attack(frames, reinstall_after=0)
    assert first.nonces == (1, 2, 3, 4, 5) and first.recovered is None
    never = protocols.krack_attack(frames, reinstall_after=5)
    assert never.reused == ()


@pytest.mark.parametrize(
    ("kwargs", "error"),
    [
        ({"frames": []}, ValueError),
        ({"frames": [b"x"], "reinstall_after": 2}, ValueError),
        ({"frames": ["text"]}, TypeError),
        ({"reinstall_after": -1}, ValueError),
    ],
)
def test_rejects_bad_input(kwargs, error):
    with pytest.raises(error):
        protocols.krack_attack(**kwargs)
