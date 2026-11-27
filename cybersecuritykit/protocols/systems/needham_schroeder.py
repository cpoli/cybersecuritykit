"""The Needham-Schroeder shared-key protocol (1978) and the Denning-Sacco replay (1981).

Alice gets a session key :math:`K_{ab}` from a trusted server S, which
shares a long-term key with every principal:

1. :math:`A \\to S: A, B, N_a`
2. :math:`S \\to A: \\{N_a, B, K_{ab}, \\{K_{ab}, A\\}_{K_{bs}}\\}_{K_{as}}`
3. :math:`A \\to B: \\{K_{ab}, A\\}_{K_{bs}}`
4. :math:`B \\to A: \\{N_b\\}_{K_{ab}}`
5. :math:`A \\to B: \\{N_b - 1\\}_{K_{ab}}`

Bob has no way to tell whether the ticket of message 3 is fresh, so anyone
who once learns an old :math:`K_{ab}` can replay its ticket forever. Denning
and Sacco's fix puts a timestamp in the ticket. Encryption is the
authenticated toy box from :mod:`cybersecuritykit.protocols.utils.symmetric`.
"""

import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.protocols.core.base import NSRun, ReplayResult
from cybersecuritykit.protocols.utils.symmetric import open_box, pack, seal_box, unpack
from cybersecuritykit.protocols.utils.trace import encode_int, transcript

__all__: list[str] = ["denning_sacco_replay", "needham_schroeder"]


def _nonce(rng: random.Random) -> int:
    return rng.getrandbits(64)


def needham_schroeder(*, timestamps: bool = False, now: int = 0, seed: int = DEFAULT_SEED) -> NSRun:
    """Run the five-message shared-key protocol between A, B and the server S.

    Parameters
    ----------
    timestamps : bool, default False
        Put the server's clock ``now`` into the ticket (Denning and Sacco).
    now : int, default 0
        The server's clock, in seconds.
    seed : int
        Seeds the keys and nonces.

    Returns
    -------
    NSRun
        The keys, the ticket for Bob and the transcript.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> run = protocols.needham_schroeder(seed=1)
    >>> run.completed, len(run.transcript)
    (True, 5)
    """
    _validation.integer(now, "now")
    _validation.seed(seed)
    rng = random.Random(seed)
    k_as, k_bs, k_ab = (rng.randbytes(16) for _ in range(3))
    n_a = _nonce(rng)
    ticket_fields = [k_ab, b"A"] + ([encode_int(now)] if timestamps else [])
    ticket = seal_box(k_bs, pack(*ticket_fields), rng.randbytes(8))
    reply = seal_box(k_as, pack(encode_int(n_a), b"B", k_ab, ticket), rng.randbytes(8))
    # A checks her nonce and the peer name, then forwards the ticket.
    got_na, peer, a_key, forwarded = unpack(open_box(k_as, reply))
    alice_ok = int.from_bytes(got_na, "big") == n_a and peer == b"B"
    # B opens the ticket and challenges A under the new key.
    b_key = unpack(open_box(k_bs, forwarded))[0]
    n_b = _nonce(rng)
    challenge = seal_box(b_key, encode_int(n_b), rng.randbytes(8))
    answer = int.from_bytes(open_box(a_key, challenge), "big") - 1
    response = seal_box(a_key, encode_int(answer), rng.randbytes(8))
    bob_ok = int.from_bytes(open_box(b_key, response), "big") == n_b - 1
    stamp = ", T" if timestamps else ""
    messages = [
        ("A", "S", "A, B, Na"),
        ("S", "A", f"{{Na, B, Kab, {{Kab, A{stamp}}}Kbs}}Kas"),
        ("A", "B", f"{{Kab, A{stamp}}}Kbs"),
        ("B", "A", "{Nb}Kab"),
        ("A", "B", "{Nb - 1}Kab"),
    ]
    return NSRun(
        alice_key=k_as,
        bob_key=k_bs,
        session_key=k_ab,
        ticket=ticket,
        timestamp=now if timestamps else None,
        completed=alice_ok and bob_ok,
        transcript=transcript(messages),
    )


def denning_sacco_replay(
    run: NSRun, *, now: int, window: int = 60, seed: int = DEFAULT_SEED
) -> ReplayResult:
    """Replay an old ticket to Bob, as an attacker who has since learnt its :math:`K_{ab}`.

    Bob opens the ticket with :math:`K_{bs}`. If it carries a timestamp
    more than ``window`` seconds from Bob's clock ``now`` he rejects it;
    otherwise he challenges the sender with :math:`\\{N_b\\}_{K_{ab}}`, which
    the attacker answers with the compromised key.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> old = protocols.needham_schroeder(seed=1)
    >>> protocols.denning_sacco_replay(old, now=86_400).accepted
    True
    >>> stamped = protocols.needham_schroeder(timestamps=True, seed=1)
    >>> protocols.denning_sacco_replay(stamped, now=86_400).reason
    'stale timestamp'
    """
    _validation.integer(now, "now")
    _validation.integer(window, "window")
    _validation.seed(seed)
    rng = random.Random(seed)
    fields = unpack(open_box(run.bob_key, run.ticket))
    stamp = ", T" if len(fields) == 3 else ""
    messages = [("M", "B", f"{{Kab, A{stamp}}}Kbs")]
    if stamp and abs(now - int.from_bytes(fields[2], "big")) > window:
        return ReplayResult(False, "stale timestamp", transcript(messages))
    bob_key = fields[0]
    n_b = _nonce(rng)
    challenge = seal_box(bob_key, encode_int(n_b), rng.randbytes(8))
    stolen = run.session_key  # the compromised session key
    answer = int.from_bytes(open_box(stolen, challenge), "big") - 1
    response = seal_box(stolen, encode_int(answer), rng.randbytes(8))
    accepted = int.from_bytes(open_box(bob_key, response), "big") == n_b - 1
    messages += [("B", "M", "{Nb}Kab"), ("M", "B", "{Nb - 1}Kab")]
    reason = "the attacker answered the challenge with the compromised key"
    return ReplayResult(accepted, reason, transcript(messages))
