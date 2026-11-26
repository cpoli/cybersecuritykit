"""Lamport's hash-chain one-time passwords and CHAP challenge-response."""

import hashlib

import pytest

import cybersecuritykit as csk

auth = csk.auth


def test_lamport_chain_is_iterated_hashing():
    chain = auth.lamport_chain(b"secret", 3)
    assert chain[0] == b"secret" and len(chain) == 4
    assert chain[2] == hashlib.sha256(hashlib.sha256(b"secret").digest()).digest()


def test_lamport_logins_walk_the_chain_backwards_and_reject_replays():
    chain = auth.lamport_chain(b"secret", 5)
    server = auth.lamport_server(b"secret", 5)
    assert server.last == chain[5] and server.remaining == 5
    for i in (4, 3, 2):
        result = auth.lamport_verify(server, chain[i])
        assert result.accepted and result.server.last == chain[i]
        replay = auth.lamport_verify(result.server, chain[i])
        assert not replay.accepted and replay.server == result.server
        server = result.server
    # An eavesdropper's captured value is useless: the next one is a hash preimage.
    assert not auth.lamport_verify(server, chain[3]).accepted
    assert server.remaining == 2


def test_an_exhausted_lamport_server_accepts_nothing():
    server = auth.lamport_server(b"s", 1)
    server = auth.lamport_verify(server, auth.lamport_chain(b"s", 1)[0]).server
    assert server.remaining == 0
    assert not auth.lamport_verify(server, hashlib.sha256(b"x").digest()).accepted


def test_lamport_rejects_bad_arguments():
    with pytest.raises(ValueError):
        auth.lamport_chain(b"", 3)
    with pytest.raises(ValueError):
        auth.lamport_chain(b"s", 0)
    with pytest.raises(TypeError):
        auth.lamport_verify(auth.lamport_server(b"s", 2), "x")


def test_chap_response_is_md5_of_identifier_secret_and_challenge():
    challenge = auth.chap_challenge(seed=1)
    assert len(challenge) == 16 and challenge == auth.chap_challenge(seed=1)
    response = auth.chap_response(7, "kabo", challenge)
    assert response == hashlib.md5(bytes([7]) + b"kabo" + challenge).digest()
    assert auth.chap_verify(7, "kabo", challenge, response)
    assert not auth.chap_verify(8, "kabo", challenge, response)
    assert not auth.chap_verify(7, "kabo", auth.chap_challenge(seed=2), response)


def test_a_captured_exchange_falls_to_an_offline_dictionary():
    exchanges = [
        auth.chap_exchange("alice", "kabo", identifier=1, seed=1),
        auth.chap_exchange("bob", "Tusemi!9x", identifier=2, seed=2),
    ]
    result = auth.chap_dictionary_attack(exchanges, ["tusi", "kabo", "mela"])
    assert dict(result.cracked) == {"alice": "kabo"}
    assert result.guess_numbers["alice"] == 2 and result.hashes == 2 + 2 + 1
    assert result.fraction == 0.5
    # Once every exchange is cracked the attack stops guessing.
    early = auth.chap_dictionary_attack(exchanges[:1], ["kabo", "mela", "tusi"])
    assert early.guesses == 1 and early.hashes == 1


def test_chap_rejects_bad_arguments():
    with pytest.raises(ValueError):
        auth.chap_challenge(seed=1, size=0)
    with pytest.raises(ValueError):
        auth.chap_response(256, "kabo", b"x")
    with pytest.raises(TypeError):
        auth.chap_response(1, b"kabo", b"x")
