"""Signal's X3DH and double ratchet: agreement, forward secrecy and healing."""

import pytest

import cybersecuritykit as csk

protocols = csk.protocols


def test_x3dh_agrees_with_and_without_a_one_time_prekey():
    with_opk = protocols.x3dh(seed=7)
    without = protocols.x3dh(one_time_prekey=False, seed=7)
    for result in (with_opk, without):
        assert result.agreed and result.signature_valid and len(result.alice_key) == 32
    assert with_opk.one_time_prekey and not without.one_time_prekey
    assert with_opk.alice_key != without.alice_key
    assert "OPK_B" in with_opk.transcript[0].label
    assert "OPK_B" not in without.transcript[0].label


def test_x3dh_aborts_on_a_forged_signed_prekey():
    result = protocols.x3dh(forge_prekey=True, seed=7)
    assert not result.signature_valid and not result.agreed
    assert result.alice_key == result.bob_key == b""
    assert result.transcript[1].sender == "M"


def test_double_ratchet_delivers_every_message_with_fresh_keys():
    session = protocols.double_ratchet("AABBBAB", seed=7)
    assert all(session.decrypted)
    assert session.dh_steps == 4  # one per change of direction
    assert [m.chain_index for m in session.messages] == [0, 1, 0, 1, 2, 0, 0]
    assert len({m.ratchet_public for m in session.messages}) == 4
    assert len({m.ciphertext for m in session.messages}) == 7
    assert session.messages[3].plaintext == b"message 3 from B"


def test_double_ratchet_takes_explicit_plaintexts():
    session = protocols.double_ratchet("AB", [b"hi", b""], seed=1)
    assert [m.plaintext for m in session.messages] == [b"hi", b""]
    assert session.decrypted == (True, True)


@pytest.mark.parametrize(
    ("args", "error"),
    [
        (("",), ValueError),
        (("AXB",), ValueError),
        (("BA",), ValueError),
        ((["A"],), ValueError),
        (("AB", [b"one"]), ValueError),
        (("A", ["text"]), TypeError),
    ],
)
def test_double_ratchet_rejects_bad_input(args, error):
    with pytest.raises(error):
        protocols.double_ratchet(*args)


def test_compromise_reads_a_window_then_heals():
    result = protocols.ratchet_compromise("AABBBAAB", 3, seed=7)
    assert result.compromised_at == 3 and result.senders == tuple("AABBBAAB")
    assert result.decryptable == (False, False, False, True, True, False, False, False)


def test_compromise_follows_alices_current_chain_and_bobs_next():
    result = protocols.ratchet_compromise("AABA", 1, seed=7)
    assert result.decryptable == (False, True, True, False)


def test_compromise_before_the_first_message():
    result = protocols.ratchet_compromise("AB", 0, seed=7)
    assert result.decryptable == (False, False)


def test_compromise_index_must_name_a_message():
    with pytest.raises(ValueError, match="compromised_at"):
        protocols.ratchet_compromise("AB", 2)
    with pytest.raises(ValueError):
        protocols.ratchet_compromise("AB", -1)
