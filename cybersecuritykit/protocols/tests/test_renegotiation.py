"""The TLS renegotiation splice and the RFC 5746 binding."""

import pytest

import cybersecuritykit as csk

protocols = csk.protocols


def test_attacker_prefix_is_credited_to_the_victim():
    result = protocols.tls_renegotiation(seed=2)
    assert result.injected and not result.aborted
    assert result.server_stream.startswith(b"GET /transfer?to=mallory")
    assert result.server_stream.endswith(b"Cookie: session=alice\r\n\r\n")
    assert any("HelloRequest" in m.label for m in result.transcript)


def test_rfc5746_binding_makes_the_server_abort():
    result = protocols.tls_renegotiation(secure_renegotiation=True, seed=2)
    assert result.aborted and not result.injected
    assert result.server_stream == b""
    assert "renegotiation_info" in result.transcript[-1].label


def test_without_an_attacker_the_server_sees_only_the_request():
    for secure in (False, True):
        result = protocols.tls_renegotiation(attacker=False, secure_renegotiation=secure)
        assert result.server_stream == b"GET /transfer?to=bob&amount=10 HTTP/1.1\r\n" + (
            b"Cookie: session=alice\r\n\r\n"
        )
        assert not result.injected and not result.aborted
        assert len(result.transcript) == 4


def test_empty_prefix_is_not_an_injection():
    result = protocols.tls_renegotiation(prefix=b"", request=b"GET / HTTP/1.1\r\n\r\n")
    assert result.server_stream == b"GET / HTTP/1.1\r\n\r\n" and not result.injected


def test_rejects_non_bytes():
    with pytest.raises(TypeError):
        protocols.tls_renegotiation(prefix="GET")  # type: ignore[arg-type]
