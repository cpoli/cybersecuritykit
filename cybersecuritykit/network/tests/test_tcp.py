"""Morris's sequence-number prediction, through the public API of cybersecuritykit.network."""

import pytest

import cybersecuritykit as csk

network = csk.network
TUPLE = ("192.0.2.10", 1023, "203.0.113.10", 514)
OTHER = ("198.51.100.66", 40000, "203.0.113.10", 514)


def test_bsd_isn_steps_128_a_second_and_64_a_connection():
    # Bellovin (1989): "incremented by a constant amount once per second,
    # and by half that amount each time a connection is initiated" (128 in 4.2BSD).
    isn = network.initial_sequence_number
    assert isn("bsd42", time=0.0) == 0
    assert isn("bsd42", time=3.7, connections=2) == 3 * 128 + 2 * 64
    assert isn("bsd42", time=2.0**25) == 0  # 128 * 2**25 wraps at 2**32


def test_rfc1948_isn_is_a_clock_plus_a_per_connection_offset():
    isn = network.initial_sequence_number
    secret = b"k" * 16
    a = isn("rfc1948", time=10.0, four_tuple=TUPLE, secret=secret)
    b = isn("rfc1948", time=11.0, four_tuple=TUPLE, secret=secret)
    # The 4-microsecond clock advances 250,000 a second.
    assert (b - a) % 2**32 == 250_000
    other = isn("rfc1948", time=10.0, four_tuple=OTHER, secret=secret)
    assert other != a
    rekeyed = isn("rfc1948", time=10.0, four_tuple=TUPLE, secret=b"q" * 16)
    assert rekeyed != a


def test_isn_rejects_bad_arguments():
    isn = network.initial_sequence_number
    with pytest.raises(ValueError, match="scheme"):
        isn("random", time=0.0)
    with pytest.raises(ValueError, match="four_tuple"):
        isn("rfc1948", time=0.0, secret=b"k")
    with pytest.raises(ValueError, match="secret"):
        isn("rfc1948", time=0.0, four_tuple=TUPLE)
    with pytest.raises(ValueError, match="time"):
        isn("bsd42", time=-1.0)
    with pytest.raises(ValueError, match="connections"):
        isn("bsd42", time=0.0, connections=-1)


def test_morris_attack_succeeds_against_bsd_when_the_trusted_host_is_silenced():
    result = network.sequence_prediction("bsd42", guesses=16, background_rate=0.0, seed=4)
    assert result.success and result.reason == "predicted"
    assert result.actual in result.predictions
    assert result.predictions[result.guesses_used - 1] == result.actual
    # One genuine SYN and RST, one spoofed SYN, then one ACK per guess.
    assert result.packets == 3 + result.guesses_used
    assert (result.actual - result.observed) % 2**32 in {64, 192, 320}


def test_morris_attack_success_grows_with_guesses():
    def wins(guesses):
        return sum(
            network.sequence_prediction("bsd42", guesses=guesses, seed=s).success
            for s in range(40)
        )

    assert wins(1) < wins(12)
    assert wins(12) >= 36


def test_trusted_host_reset_kills_the_spoofed_connection():
    result = network.sequence_prediction("bsd42", guesses=16, silence_trusted=False, seed=4)
    assert not result.success
    assert result.reason == "reset by trusted host"
    assert result.guesses_used == 0 and result.packets == 3


def test_rfc1948_defeats_the_prediction():
    results = [network.sequence_prediction("rfc1948", guesses=32, seed=s) for s in range(20)]
    assert not any(result.success for result in results)
    assert all(result.reason == "no guess matched" for result in results)
    assert all(result.guesses_used == 32 and result.packets == 35 for result in results)


def test_sequence_prediction_validates_arguments():
    with pytest.raises(ValueError, match="guesses"):
        network.sequence_prediction("bsd42", guesses=0)
    with pytest.raises(ValueError, match="scheme"):
        network.sequence_prediction("tcp")
    with pytest.raises(ValueError, match="background_rate"):
        network.sequence_prediction("bsd42", background_rate=-1.0)
    with pytest.raises(TypeError, match="background_rate"):
        network.sequence_prediction("bsd42", background_rate="fast")  # type: ignore[arg-type]
