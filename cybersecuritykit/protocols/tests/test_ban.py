"""BAN logic: message meaning, nonce verification and jurisdiction."""

import pytest

import cybersecuritykit as csk

protocols = csk.protocols
believes, sees, said = protocols.ban_believes, protocols.ban_sees, protocols.ban_said
controls, fresh, key = protocols.ban_controls, protocols.ban_fresh, protocols.ban_key
enc, and_ = protocols.ban_encrypted, protocols.ban_and


def ticket_assumptions(stamped: bool) -> list[csk.protocols.BANFormula]:
    session = key("A", "B", "Kab")
    body = and_("T", session) if stamped else session
    assumptions = [
        believes("B", key("B", "S", "Kbs")),
        believes("B", controls("S", session)),
        sees("B", enc(body, "Kbs")),
    ]
    if stamped:
        assumptions.append(believes("B", fresh("T")))
    return assumptions


def test_formulas_print_in_ban_notation():
    assert str(believes("A", fresh("Na"))) == "A |≡ (#(Na))"
    assert str(sees("B", enc("X", "K"))) == "B ◁ ({X}K)"
    assert str(said("S", "X")) == "S |~ (X)"
    assert str(controls("S", key("A", "B", "K"))) == "S ⇒ (A <-K-> B)"
    assert str(and_("T", "X")) == "T, X"


def test_constructors_validate_their_arguments():
    with pytest.raises(TypeError):
        believes("A", 3)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        believes("", "X")
    with pytest.raises(ValueError):
        and_("X")


def test_timestamped_ticket_gives_bob_the_session_key():
    goal = believes("B", key("A", "B", "Kab"))
    result = protocols.ban_analyze(ticket_assumptions(True), [goal])
    assert result.achieved == (True,)
    assert believes("B", said("S", and_("T", key("A", "B", "Kab")))) in result.derived
    assert believes("B", believes("S", key("A", "B", "Kab"))) in result.derived
    assert result.rounds >= 3


def test_unstamped_ticket_leaves_freshness_unproven():
    # The gap that Denning and Sacco exploited: nothing tells B the key is new.
    goal = believes("B", key("A", "B", "Kab"))
    result = protocols.ban_analyze(ticket_assumptions(False), [goal])
    assert result.achieved == (False,)
    assert believes("B", said("S", key("A", "B", "Kab"))) in result.derived


def test_rules_decompose_conjunctions_and_reverse_keys():
    assumptions = [
        believes("A", key("S", "A", "Kas")),
        sees("A", enc(and_("Na", "X"), "Kas")),
        believes("A", fresh("Na")),
        believes("A", and_("P", "Q")),
    ]
    result = protocols.ban_analyze(assumptions, [believes("A", believes("S", "X")), sees("A", "X")])
    assert result.achieved == (True, True)
    assert believes("A", "Q") in result.derived
    assert believes("A", said("S", "Na")) in result.derived
    with pytest.raises(TypeError):
        protocols.ban_analyze(["X"], [])  # type: ignore[list-item]


def test_nothing_follows_from_ciphertext_under_an_unknown_key():
    assumptions = [sees("A", enc("X", "Kzz")), said("S", "X")]
    result = protocols.ban_analyze(assumptions, [sees("A", "X")])
    assert result.achieved == (False,)
    assert result.derived == frozenset(assumptions) and result.rounds == 1
