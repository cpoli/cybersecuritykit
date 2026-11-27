"""Identity misbinding in signed Diffie-Hellman, and the SIGMA fix."""

import cybersecuritykit as csk

protocols = csk.protocols


def test_honest_signed_dh_binds_both_identities():
    result = protocols.signed_dh(attacker=False, seed=3)
    assert result.protocol == "signed-dh"
    assert (result.alice_peer, result.bob_peer) == ("B", "A")
    assert result.keys_match and not result.misbinding
    assert len(result.transcript) == 3


def test_attacker_misbinds_bob_without_learning_the_key():
    result = protocols.signed_dh(seed=3)
    assert result.alice_peer == "B" and result.bob_peer == "M"
    assert result.keys_match and result.misbinding
    assert result.transcript[-1].sender == "M"
    assert "sig_M" in result.transcript[-1].label


def test_sigma_mac_over_the_identity_stops_the_misbinding():
    result = protocols.signed_dh(sigma=True, seed=3)
    assert result.protocol == "sigma"
    assert result.bob_peer is None and not result.misbinding
    assert "MAC" in result.transcript[-1].label
    honest = protocols.signed_dh(sigma=True, attacker=False, seed=3)
    assert (honest.alice_peer, honest.bob_peer) == ("B", "A") and honest.keys_match
