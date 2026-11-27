"""The Dolev-Yao attacker, Lowe's attack and the toy model checker."""

import pytest

import cybersecuritykit as csk

protocols = csk.protocols
Atom, Enc, Pk, Sk = protocols.Atom, protocols.Encrypted, protocols.PublicKey, protocols.PrivateKey


def test_terms_print_in_alice_and_bob_notation():
    message = Enc(protocols.pair(Atom("Na"), Atom("A")), Pk("B"))
    assert str(message) == "{Na, A}pk(B)"
    assert str(Enc(Atom("Nb"), Sk("S"))) == "{Nb}sk(S)"
    assert protocols.pair(Atom("x")) == Atom("x")
    with pytest.raises(ValueError):
        protocols.pair()


def test_attacker_opens_only_what_its_keys_allow():
    secret = Atom("K")
    knowledge = {Enc(secret, Pk("I")), Sk("I"), Enc(Atom("Nb"), Pk("B"))}
    result = protocols.dolev_yao(knowledge, secret)
    assert result.derivable
    assert not protocols.dolev_yao_derivable(knowledge, Atom("Nb"))
    assert result.sizes[0] == 3 and result.sizes[-1] == len(result.knowledge)
    assert result.rounds == len(result.sizes)


def test_signatures_open_with_the_public_key():
    knowledge = {Enc(Atom("m"), Sk("A")), Pk("A")}
    assert protocols.dolev_yao_derivable(knowledge, Atom("m"))


def test_symmetric_keys_chain_through_several_rounds():
    # {K2}K1, {K3}K2, {secret}K3 and K1: three decryptions in sequence.
    knowledge = {
        Enc(Atom("K2"), Atom("K1")),
        Enc(Atom("K3"), Atom("K2")),
        Enc(Atom("secret"), Atom("K3")),
        Atom("K1"),
    }
    result = protocols.dolev_yao(knowledge, Atom("secret"))
    assert result.derivable and result.rounds >= 3


def test_attacker_synthesizes_pairs_and_encryptions():
    knowledge = {Atom("Na"), Atom("A"), Pk("B")}
    target = Enc(protocols.pair(Atom("Na"), Atom("A")), Pk("B"))
    assert protocols.dolev_yao_derivable(knowledge, target)
    assert not protocols.dolev_yao_derivable(knowledge, Enc(Atom("Na"), Pk("C")))
    pairs = {protocols.pair(Atom("x"), Atom("y"))}
    assert protocols.dolev_yao_derivable(pairs, Atom("y"))
    with pytest.raises(TypeError):
        protocols.dolev_yao({"Na"}, Atom("Na"))  # type: ignore[arg-type]


def test_lowe_attack_fools_bob_and_leaks_his_nonce():
    result = protocols.lowe_attack()
    assert result.bob_fooled and result.nonce_leaked
    assert result.rejected_at is None
    assert len(result.transcript) == 6
    assert str(result.transcript[1].label) == "{Na, A}pk(B)"


def test_lowes_fix_makes_alice_reject_message_four():
    result = protocols.lowe_attack(fixed=True)
    assert not result.bob_fooled and not result.nonce_leaked
    assert result.rejected_at == 4
    assert len(result.transcript) == 4
    assert "B" in result.transcript[2].label


def test_model_checker_finds_lowes_attack_on_nspk():
    result = protocols.model_check("nspk")
    assert result.attack_found
    assert result.protocol == "nspk"
    # The shortest violation is secrecy: Nb leaks at message 5, before B is fooled.
    assert len(result.trace) == 5
    assert result.trace[-1].label == "{Nb}pk(I)"
    assert result.trace[0].receiver == "I"
    assert result.states > 1


def test_model_checker_finds_no_attack_on_needham_schroeder_lowe():
    result = protocols.model_check("nsl")
    assert not result.attack_found and result.trace == ()
    assert result.states > protocols.model_check("nspk").states


def test_model_checker_respects_its_bounds():
    small = protocols.model_check("nsl", max_states=5)
    assert not small.attack_found and small.states == 5
    with pytest.raises(ValueError):
        protocols.model_check("tls")
    with pytest.raises(ValueError):
        protocols.model_check("nspk", max_states=0)
