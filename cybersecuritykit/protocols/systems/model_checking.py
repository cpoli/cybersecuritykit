"""Lowe's attack on Needham-Schroeder public key (1995) and a toy model checker (1996).

The Needham-Schroeder public-key protocol (NSPK) is

1. :math:`A \\to B: \\{N_a, A\\}_{pk(B)}`
2. :math:`B \\to A: \\{N_a, N_b\\}_{pk(A)}`
3. :math:`A \\to B: \\{N_b\\}_{pk(B)}`

Lowe found that if A starts a run with a dishonest I, then I can replay A's
messages to B so that B believes it is talking to A. His fix (NSL) puts the
responder's name in message 2: :math:`\\{N_a, N_b, B\\}_{pk(A)}`. Lowe found
the attack with the FDR model checker; :func:`model_check` is a much
smaller breadth-first search over the same idea: one initiator A, one
responder B and a :mod:`Dolev-Yao <cybersecuritykit.protocols.systems.dolev_yao>`
intruder I that controls the network.
"""

from collections import deque

from cybersecuritykit import _validation
from cybersecuritykit.protocols.core.base import (
    Atom,
    Encrypted,
    LoweAttackResult,
    ModelCheckResult,
    PrivateKey,
    PublicKey,
    Term,
)
from cybersecuritykit.protocols.systems.dolev_yao import (
    _synthesizable,
    dolev_yao_closure,
    dolev_yao_derivable,
    pair,
)
from cybersecuritykit.protocols.utils.trace import transcript

__all__: list[str] = ["lowe_attack", "model_check"]

_A, _B, _I = Atom("A"), Atom("B"), Atom("I")
_NA, _NB, _NI = Atom("Na"), Atom("Nb"), Atom("Ni")
_INTRUDER = frozenset(
    {_A, _B, _I, _NI, PublicKey("A"), PublicKey("B"), PublicKey("I"), PrivateKey("I")}
)
_PROTOCOLS = ("nspk", "nsl")


def _first(nonce: Term, sender: str, to: str) -> Term:
    return Encrypted(pair(nonce, Atom(sender)), PublicKey(to))


def _second(fixed: bool, na: Term, nb: Term, responder: str, to: str) -> Term:
    body = pair(na, nb, Atom(responder)) if fixed else pair(na, nb)
    return Encrypted(body, PublicKey(to))


def _third(nonce: Term, to: str) -> Term:
    return Encrypted(nonce, PublicKey(to))


def lowe_attack(*, fixed: bool = False) -> LoweAttackResult:
    """Replay Lowe's six-message attack, checking each intruder message is derivable.

    With ``fixed=True`` the protocol is NSL, and A rejects message 4
    because it names B where A expected I.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> attack = protocols.lowe_attack()
    >>> attack.bob_fooled, attack.nonce_leaked
    (True, True)
    >>> protocols.lowe_attack(fixed=True).rejected_at
    4

    References
    ----------
    G. Lowe, "An attack on the Needham-Schroeder public-key authentication
    protocol", Information Processing Letters 56(3), 1995, pp. 131-133.
    """
    knowledge = set(_INTRUDER)
    m1 = _first(_NA, "A", "I")
    knowledge.add(m1)
    m2 = _first(_NA, "A", "B")
    m3 = _second(fixed, _NA, _NB, "B", "A")
    knowledge.add(m3)
    messages = [
        ("A", "I", str(m1)),
        ("I(A)", "B", str(m2)),
        ("B", "I(A)", str(m3)),
        ("I", "A", str(m3)),
    ]
    # A ran the protocol with I, so she expects I's name in an NSL message 2.
    if m3 != _second(fixed, _NA, _NB, "I", "A"):
        return LoweAttackResult(fixed, False, False, 4, transcript(messages))
    m5 = _third(_NB, "I")
    knowledge.add(m5)
    m6 = _third(_NB, "B")
    messages += [("A", "I", str(m5)), ("I(A)", "B", str(m6))]
    fooled = dolev_yao_derivable(knowledge, m6)
    return LoweAttackResult(
        fixed, fooled, dolev_yao_derivable(knowledge, _NB), None, transcript(messages)
    )


def model_check(protocol: str = "nspk", *, max_states: int = 100_000) -> ModelCheckResult:
    """Breadth-first search for an attack on NSPK or NSL.

    A state holds the initiator A's progress (idle, waiting for message 2
    from her chosen peer B or I, or done), the responder B's progress and
    claimed peer, and the intruder's knowledge. The intruder may deliver
    any message it can derive that an honest party would accept. An attack
    is a state where B finished a run it believes is with A although A
    never ran with B, or where B's nonce for a run with A is derivable.

    Parameters
    ----------
    protocol : {"nspk", "nsl"}
        Needham-Schroeder public key, or Lowe's fixed version.
    max_states : int, default 100_000
        Stop after visiting this many states.

    Returns
    -------
    ModelCheckResult
        Whether an attack was found, the shortest attack trace, and the
        number of states visited.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> protocols.model_check("nspk").attack_found
    True
    >>> protocols.model_check("nsl").attack_found
    False

    References
    ----------
    G. Lowe, "Breaking and fixing the Needham-Schroeder public-key protocol
    using FDR", TACAS 1996, LNCS 1055, pp. 147-166.
    """
    if protocol not in _PROTOCOLS:
        raise ValueError(f"protocol must be one of {_PROTOCOLS}, not {protocol!r}")
    _validation.integer(max_states, "max_states", minimum=1)
    fixed = protocol == "nsl"
    nonces = (_NA, _NB, _NI)
    Trace = tuple[tuple[str, str, str], ...]
    State = tuple[tuple[str, str], tuple[str, str], frozenset[Term]]
    start: State = (("idle", ""), ("idle", ""), _INTRUDER)
    queue: deque[tuple[State, Trace]] = deque([(start, ())])
    seen = {start}
    states = 0
    while queue and states < max_states:
        (alice, bob, knowledge), trace = queue.popleft()
        states += 1
        closed, _ = dolev_yao_closure(knowledge)
        if bob[1] == "A" and (
            (bob[0] == "done" and alice[1] != "B") or _synthesizable(_NB, closed)
        ):
            return ModelCheckResult(protocol, True, transcript(trace), states)
        moves: list[tuple[State, Trace]] = []
        if alice[0] == "idle":
            for peer in ("B", "I"):
                m = _first(_NA, "A", peer)
                moves.append(
                    (
                        (("wait", peer), bob, knowledge | {m}),
                        (("A", peer, str(m)),),
                    )
                )
        if alice[0] == "wait":
            for n in nonces:
                m = _second(fixed, _NA, n, alice[1], "A")
                if _synthesizable(m, closed):
                    reply = _third(n, alice[1])
                    moves.append(
                        (
                            (("done", alice[1]), bob, knowledge | {reply}),
                            (("I", "A", str(m)), ("A", alice[1], str(reply))),
                        )
                    )
        if bob[0] == "idle":
            for n in nonces:
                for claimed in ("A", "I"):
                    m = _first(n, claimed, "B")
                    if _synthesizable(m, closed):
                        reply = _second(fixed, n, _NB, "B", claimed)
                        moves.append(
                            (
                                (alice, ("wait", claimed), knowledge | {reply}),
                                (("I", "B", str(m)), ("B", claimed, str(reply))),
                            )
                        )
        if bob[0] == "wait" and _synthesizable(_third(_NB, "B"), closed):
            moves.append(
                (
                    (alice, ("done", bob[1]), knowledge),
                    (("I", "B", str(_third(_NB, "B"))),),
                )
            )
        for state, step in moves:
            if state not in seen:
                seen.add(state)
                queue.append((state, trace + step))
    return ModelCheckResult(protocol, False, (), states)
