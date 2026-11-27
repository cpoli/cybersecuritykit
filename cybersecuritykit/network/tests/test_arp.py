"""ARP cache poisoning, through the public API of cybersecuritykit.network."""

import pytest

import cybersecuritykit as csk

network = csk.network
VICTIM, GATEWAY, ATTACKER, OTHER = "192.0.2.10", "192.0.2.1", "192.0.2.66", "192.0.2.20"
MAC = network.documentation_mac


def cache(policy="rfc826"):
    return network.ArpCache(VICTIM, ((GATEWAY, MAC(1)),), policy)


def test_documentation_macs_come_from_rfc_7042():
    assert MAC(0x66) == "00:00:5e:00:53:66"
    with pytest.raises(ValueError, match="index"):
        MAC(256)


def test_rfc826_merge_updates_a_known_sender_even_when_not_addressed():
    # RFC 826: "If the pair <protocol type, sender protocol address> is already
    # in my translation table, update the sender hardware address field".
    forged = network.ArpPacket("reply", GATEWAY, MAC(0x66), OTHER, MAC(20))
    after = network.arp_receive(cache(), forged)
    assert after.resolve(GATEWAY) == MAC(0x66)


def test_rfc826_adds_new_senders_only_when_the_packet_is_for_us():
    stranger = network.ArpPacket("request", OTHER, MAC(20), GATEWAY)
    assert network.arp_receive(cache(), stranger).resolve(OTHER) is None
    addressed = network.ArpPacket("request", OTHER, MAC(20), VICTIM)
    assert network.arp_receive(cache(), addressed).resolve(OTHER) == MAC(20)


def test_static_entries_ignore_every_packet():
    forged = network.ArpPacket("reply", GATEWAY, MAC(0x66), VICTIM, MAC(10))
    addressed = network.ArpPacket("request", OTHER, MAC(20), VICTIM)
    static = cache("static")
    assert network.arp_receive(static, forged) == static
    assert network.arp_receive(static, addressed) == static


def test_poisoning_intercepts_most_frames_and_static_arp_stops_it():
    poisoned = network.arp_poison(seed=1)
    assert poisoned.frames > 100
    assert 0.9 < poisoned.fraction <= 1
    assert poisoned.intercepted == round(poisoned.fraction * poisoned.frames)
    assert poisoned.final_mac == MAC(0x66)
    static = network.arp_poison(policy="static", seed=1)
    assert (static.intercepted, static.final_mac) == (0, MAC(1))


def test_slower_poisoning_loses_more_frames_to_the_real_gateway():
    fast = network.arp_poison(poison_interval=1.0, seed=3)
    slow = network.arp_poison(poison_interval=20.0, seed=3)
    assert slow.fraction < fast.fraction


def test_a_silent_victim_sends_no_frames():
    quiet = network.arp_poison(duration=0.01, frame_rate=0.001, seed=1)
    assert (quiet.frames, quiet.fraction) == (0, 0.0)


def test_arp_poison_is_reproducible():
    assert network.arp_poison(seed=5) == network.arp_poison(seed=5)


@pytest.mark.parametrize(
    ("args", "error", "match"),
    [
        (("ask", GATEWAY, MAC(1), VICTIM), ValueError, "op"),
        (("reply", GATEWAY, "aa:bb:cc:dd:ee:ff", VICTIM), ValueError, "sender_mac"),
        (("reply", GATEWAY, 5, VICTIM), TypeError, "sender_mac"),
        (("reply", "10.0.0.1", MAC(1), VICTIM), ValueError, "sender_ip"),
        (("reply", GATEWAY, MAC(1), VICTIM, "x"), ValueError, "target_mac"),
    ],
)
def test_arp_packet_validation(args, error, match):
    with pytest.raises(error, match=match):
        network.ArpPacket(*args)


def test_arp_cache_and_attack_validation():
    with pytest.raises(ValueError, match="policy"):
        network.ArpCache(VICTIM, (), "trusting")
    with pytest.raises(ValueError, match="entries"):
        network.ArpCache(VICTIM, ((GATEWAY,),), "rfc826")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="cache"):
        network.arp_receive(None, network.ArpPacket("reply", GATEWAY, MAC(1), VICTIM))  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="packet"):
        network.arp_receive(cache(), None)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="duration"):
        network.arp_poison(duration=0, seed=1)
    with pytest.raises(ValueError, match="policy"):
        network.arp_poison(policy="trusting", seed=1)
    with pytest.raises(TypeError, match="seed"):
        network.arp_poison(seed="1")  # type: ignore[arg-type]
