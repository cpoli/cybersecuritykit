"""The TLS 1.3 handshake against downgrade and key-share substitution."""

import pytest

import cybersecuritykit as csk

protocols = csk.protocols


def test_honest_handshake_agrees_on_the_application_secret():
    result = protocols.tls13_handshake(seed=4)
    assert result.completed and result.version == "TLS 1.3" and result.detected is None
    assert len(result.client_secret) == 32
    assert result.client_secret == result.server_secret
    assert result.transcript[-1].label == "{Finished}"
    assert protocols.tls13_handshake(seed=5).client_secret != result.client_secret


def test_downgrade_is_caught_by_the_server_random_sentinel():
    result = protocols.tls13_handshake("downgrade", seed=4)
    assert not result.completed and result.version == "TLS 1.2"
    assert result.detected == "downgrade sentinel"
    assert result.client_secret == result.server_secret == b""
    assert "DOWNGRD" in result.transcript[2].label


def test_swapped_key_share_breaks_certificate_verify():
    result = protocols.tls13_handshake("key_share", seed=4)
    assert not result.completed and result.detected == "CertificateVerify"
    assert result.client_secret == b""
    assert any(m.sender == "M" and "g^m" in m.label for m in result.transcript)


def test_attack_names_are_published():
    assert protocols.TLS13_ATTACKS == ("none", "downgrade", "key_share")
    with pytest.raises(ValueError, match="attack"):
        protocols.tls13_handshake("tamper")
