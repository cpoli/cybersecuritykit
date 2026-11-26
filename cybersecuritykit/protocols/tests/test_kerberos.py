"""Toy Kerberos: tickets, authenticators, lifetimes, clock skew and the replay cache."""

import dataclasses

import pytest

import cybersecuritykit as csk

protocols = csk.protocols
USERS = {"alice": "correct horse", "bob": "hunter2"}


def realm(**kwargs: int) -> csk.protocols.KerberosRealm:
    return protocols.kerberos_realm(USERS, ["files"], seed=3, **kwargs)


def test_realm_holds_one_key_per_principal():
    r = realm()
    assert r.name == "EXAMPLE.TEST"
    assert [name for name, _ in r.user_keys] == ["alice", "bob"]
    assert [name for name, _ in r.service_keys] == ["files"]
    assert r.lifetime == 3600 and r.skew == 300
    assert r == realm()
    with pytest.raises(ValueError):
        protocols.kerberos_realm({}, ["files"])
    with pytest.raises(ValueError):
        protocols.kerberos_realm(USERS, [])


def test_login_gets_a_service_ticket_through_the_tgs():
    r = realm()
    login = protocols.kerberos_login(r, "alice", "correct horse", "files", now=1000)
    assert login.granted and login.ticket is not None
    assert login.ticket.client == "alice" and login.ticket.service == "files"
    assert login.ticket.expires == 1000 + r.lifetime
    assert [m.receiver for m in login.transcript] == ["AS", "alice", "TGS", "alice"]


def test_wrong_password_cannot_open_the_as_reply():
    login = protocols.kerberos_login(realm(), "alice", "wrong", "files", now=0)
    assert not login.granted and login.ticket is None
    assert len(login.transcript) == 2


def test_login_rejects_unknown_principals():
    with pytest.raises(ValueError, match="user"):
        protocols.kerberos_login(realm(), "mallory", "x", "files", now=0)
    with pytest.raises(ValueError, match="service"):
        protocols.kerberos_login(realm(), "alice", "correct horse", "printer", now=0)


def test_service_accepts_a_fresh_request_once():
    r = realm()
    ticket = protocols.kerberos_login(r, "bob", "hunter2", "files", now=0).ticket
    assert ticket is not None
    request = protocols.kerberos_ap_request(ticket, now=10)
    verdicts = protocols.kerberos_serve(r, "files", [(12, request), (20, request)])
    assert [v.reason for v in verdicts] == ["accepted", "replayed authenticator"]
    assert verdicts[0].accepted and not verdicts[1].accepted


def test_service_enforces_lifetime_skew_and_ticket_integrity():
    r = realm(lifetime=100, skew=5)
    ticket = protocols.kerberos_login(r, "alice", "correct horse", "files", now=0).ticket
    assert ticket is not None
    late = protocols.kerberos_ap_request(ticket, now=150)
    skewed = protocols.kerberos_ap_request(ticket, now=10)
    forged = dataclasses.replace(protocols.kerberos_ap_request(ticket, now=30), ticket=b"x")
    impostor = dataclasses.replace(protocols.kerberos_ap_request(ticket, now=40), client="bob")
    verdicts = protocols.kerberos_serve(
        r, "files", [(150, late), (50, skewed), (30, forged), (40, impostor)]
    )
    assert [v.reason for v in verdicts] == [
        "expired ticket",
        "clock skew",
        "bad ticket",
        "bad authenticator",
    ]
    with pytest.raises(ValueError, match="service"):
        protocols.kerberos_serve(r, "printer", [])
