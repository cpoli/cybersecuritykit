"""SYN flooding and SYN cookies, through the public API of cybersecuritykit.network."""

import pytest

import cybersecuritykit as csk

network = csk.network
TUPLE = ("192.0.2.10", 40000, "203.0.113.10", 80)
SECRET = b"server secret"


def test_without_flood_every_client_is_served():
    calm = network.syn_flood(attack_rate=0.0, seed=1)
    assert calm.legit_attempts > 0
    assert calm.legit_served == calm.legit_attempts
    assert calm.success_rate == 1.0


def test_a_flood_fills_the_backlog_and_starves_clients():
    flood = network.syn_flood(seed=1)
    assert flood.peak_backlog == 128
    assert flood.success_rate < 0.1


def test_syn_cookies_serve_everyone_without_extra_state():
    cookies = network.syn_flood(syncookies=True, seed=1)
    assert cookies.success_rate == 1.0
    assert cookies.peak_backlog == 128
    assert cookies.cookies_sent > 0


def test_a_bigger_backlog_only_raises_the_attack_rate_needed():
    # With timeout T, the backlog holds about rate * T attack entries.
    small = network.syn_flood(backlog=1024, attack_rate=10.0, duration=300.0, seed=2)
    large = network.syn_flood(backlog=1024, attack_rate=50.0, duration=300.0, seed=2)
    assert small.success_rate == 1.0
    # Full after about 1024 / 50 = 20 s; then clients win only freed slots they reach first.
    assert large.success_rate < 0.3


def test_cookie_layout_follows_bernstein():
    # Top 5 bits: t mod 32 with t counting 64-second periods; next 3: MSS index.
    cookie = network.syn_cookie(SECRET, TUPLE, mss=1460, time=64 * 33 + 5)
    assert cookie >> 27 == 1
    assert (cookie >> 24) & 7 == network.SYN_COOKIE_MSS.index(1460)
    assert network.SYN_COOKIE_MSS == (536, 1024, 1220, 1300, 1400, 1440, 1452, 1460)


def test_cookie_round_trip_recovers_the_largest_mss_not_above_the_request():
    cookie = network.syn_cookie(SECRET, TUPLE, mss=1450, time=100.0)
    assert network.check_syn_cookie(SECRET, TUPLE, cookie + 1, time=100.0) == 1440
    tiny = network.syn_cookie(SECRET, TUPLE, mss=100, time=100.0)
    assert network.check_syn_cookie(SECRET, TUPLE, tiny + 1, time=130.0) == 536


def test_cookies_expire_and_bind_to_the_connection_and_secret():
    cookie = network.syn_cookie(SECRET, TUPLE, mss=1460, time=0.0)
    ack = (cookie + 1) % 2**32
    assert network.check_syn_cookie(SECRET, TUPLE, ack, time=127.0) == 1460
    assert network.check_syn_cookie(SECRET, TUPLE, ack, time=128.0) is None
    other = ("192.0.2.11", 40000, "203.0.113.10", 80)
    assert network.check_syn_cookie(SECRET, other, ack, time=1.0) is None
    assert network.check_syn_cookie(b"other secret", TUPLE, ack, time=1.0) is None


def test_cookie_counter_wraps_mod_32():
    late = 64 * 32 * 3 + 64 * 31 + 1
    cookie = network.syn_cookie(SECRET, TUPLE, mss=1460, time=late)
    assert network.check_syn_cookie(SECRET, TUPLE, cookie + 1, time=late + 64) == 1460


def test_syn_flood_is_reproducible():
    assert network.syn_flood(seed=4) == network.syn_flood(seed=4)


def test_syn_flood_validation():
    with pytest.raises(ValueError, match="backlog"):
        network.syn_flood(backlog=0)
    with pytest.raises(ValueError, match="timeout"):
        network.syn_flood(timeout=0)
    with pytest.raises(ValueError, match="attack_rate"):
        network.syn_flood(attack_rate=-1.0)
    with pytest.raises(TypeError, match="attack_rate"):
        network.syn_flood(attack_rate="high")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="legit_rate"):
        network.syn_flood(legit_rate=0.0)
    with pytest.raises(ValueError, match="secret"):
        network.syn_cookie(b"", TUPLE, mss=1460, time=0.0)
    with pytest.raises(ValueError, match="four_tuple"):
        network.syn_cookie(SECRET, TUPLE[:3], mss=1460, time=0.0)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="mss"):
        network.syn_cookie(SECRET, TUPLE, mss=0, time=0.0)
    with pytest.raises(ValueError, match="ack"):
        network.check_syn_cookie(SECRET, TUPLE, 2**32, time=0.0)
