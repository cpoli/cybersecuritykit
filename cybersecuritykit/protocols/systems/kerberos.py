"""Kerberos (Steiner, Neuman and Schiller, 1988): Needham-Schroeder with timestamps and a TGS.

A user logs in once to the authentication server (AS), which returns a
ticket-granting ticket (TGT) and a session key sealed under a key derived
from the user's password. The ticket-granting server (TGS) turns the TGT
into service tickets without asking for the password again. Every request
carries an authenticator :math:`\\{C, t\\}_{K_{c,s}}`; services reject
expired tickets, clocks that differ by more than the allowed skew, and
authenticators they have already seen.

The toy keeps the message flow and the checks, and drops everything
else: there are no realms to cross, no encryption types and no pre-auth;
the password-to-key step is a single HKDF call where real Kerberos uses a
slow string-to-key function (see blockchainkit for PBKDF2 and scrypt).
"""

import random
from collections.abc import Iterable, Mapping

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED, EXAMPLE_DOMAIN
from cybersecuritykit.protocols.core.base import (
    APRequest,
    KerberosLogin,
    KerberosRealm,
    KerberosTicket,
    KerberosVerdict,
)
from cybersecuritykit.protocols.utils.symmetric import hkdf, open_box, pack, seal_box, unpack
from cybersecuritykit.protocols.utils.trace import encode_int, transcript

__all__: list[str] = [
    "kerberos_ap_request",
    "kerberos_login",
    "kerberos_realm",
    "kerberos_serve",
]


def _realm_name() -> str:
    return EXAMPLE_DOMAIN.upper()


def _password_key(realm: str, user: str, password: str) -> bytes:
    return hkdf(password.encode(), salt=(realm + user).encode(), info=b"string-to-key", length=16)


def _lookup(table: tuple[tuple[str, bytes], ...], name: str, kind: str) -> bytes:
    for key_name, key in table:
        if key_name == name:
            return key
    raise ValueError(f"unknown {kind} {name!r}")


def kerberos_realm(
    users: Mapping[str, str],
    services: Iterable[str],
    *,
    lifetime: int = 3600,
    skew: int = 300,
    seed: int = DEFAULT_SEED,
) -> KerberosRealm:
    """Set up a KDC: password-derived user keys and random TGS and service keys.

    Parameters
    ----------
    users : mapping of str to str
        User names and their passwords.
    services : iterable of str
        Service names.
    lifetime : int, default 3600
        Ticket lifetime in seconds.
    skew : int, default 300
        Largest clock difference a service accepts, in seconds.
    seed : int
        Seeds the TGS and service keys.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> realm = protocols.kerberos_realm({"alice": "pw"}, ["files"], seed=1)
    >>> realm.name, realm.lifetime
    ('EXAMPLE.TEST', 3600)
    """
    _validation.integer(lifetime, "lifetime", minimum=1)
    _validation.integer(skew, "skew")
    _validation.seed(seed)
    names = sorted(services)
    if not users or not names:
        raise ValueError("a realm needs at least one user and one service")
    rng = random.Random(seed)
    name = _realm_name()
    user_keys = tuple((u, _password_key(name, u, users[u])) for u in sorted(users))
    service_keys = tuple((s, rng.randbytes(16)) for s in names)
    return KerberosRealm(name, rng.randbytes(16), user_keys, service_keys, lifetime, skew)


def kerberos_login(
    realm: KerberosRealm,
    user: str,
    password: str,
    service: str,
    *,
    now: int,
    seed: int = DEFAULT_SEED,
) -> KerberosLogin:
    """Run the AS and TGS exchanges and return a service ticket.

    The client derives its key from ``password``; with the wrong password
    it cannot open the AS reply and the login stops after two messages.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> realm = protocols.kerberos_realm({"alice": "pw"}, ["files"], seed=1)
    >>> protocols.kerberos_login(realm, "alice", "pw", "files", now=0).granted
    True
    >>> protocols.kerberos_login(realm, "alice", "guess", "files", now=0).granted
    False

    References
    ----------
    J. G. Steiner, C. Neuman and J. I. Schiller, "Kerberos: an authentication
    service for open network systems", USENIX Winter Conference, 1988,
    pp. 191-202.
    """
    _validation.integer(now, "now")
    _validation.seed(seed)
    user_key = _lookup(realm.user_keys, user, "user")
    service_key = _lookup(realm.service_keys, service, "service")
    rng = random.Random(seed)
    expires = encode_int(now + realm.lifetime)
    # AS exchange: a TGT and the client-TGS session key.
    k_tgs = rng.randbytes(16)
    tgt = seal_box(realm.tgs_key, pack(user.encode(), k_tgs, expires), rng.randbytes(8))
    as_reply = seal_box(user_key, pack(k_tgs, tgt), rng.randbytes(8))
    messages = [(user, "AS", f"{user}, krbtgt"), ("AS", user, "{K_c,tgs, TGT}K_c")]
    try:
        client_tgs_key, client_tgt = unpack(
            open_box(_password_key(realm.name, user, password), as_reply)
        )
    except ValueError:
        return KerberosLogin(False, None, transcript(messages))
    # TGS exchange: the TGT and an authenticator buy a service ticket.
    authenticator = seal_box(client_tgs_key, pack(user.encode(), encode_int(now)), rng.randbytes(8))
    # The TGS opens the TGT, then the authenticator with the session key inside.
    tgt_user, tgs_session, _ = unpack(open_box(realm.tgs_key, client_tgt))
    open_box(tgs_session, authenticator)
    k_cs = rng.randbytes(16)
    ticket = seal_box(service_key, pack(tgt_user, k_cs, expires), rng.randbytes(8))
    messages += [
        (user, "TGS", f"TGT, {{{user}, t}}K_c,tgs, {service}"),
        ("TGS", user, f"{{K_c,s}}K_c,tgs, {{{user}, K_c,s, expiry}}K_{service}"),
    ]
    return KerberosLogin(
        True,
        KerberosTicket(user, service, k_cs, now + realm.lifetime, ticket),
        transcript(messages),
    )


def kerberos_ap_request(ticket: KerberosTicket, *, now: int, seed: int = DEFAULT_SEED) -> APRequest:
    """Build a service request: the ticket plus a fresh authenticator stamped ``now``.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> realm = protocols.kerberos_realm({"alice": "pw"}, ["files"], seed=1)
    >>> ticket = protocols.kerberos_login(realm, "alice", "pw", "files", now=0).ticket
    >>> protocols.kerberos_ap_request(ticket, now=5).service
    'files'
    """
    _validation.integer(now, "now")
    _validation.seed(seed)
    nonce = random.Random(seed).randbytes(8)
    body = pack(ticket.client.encode(), encode_int(now))
    return APRequest(
        ticket.client, ticket.service, ticket.ticket, seal_box(ticket.session_key, body, nonce)
    )


def _verdict(
    service_key: bytes, realm: KerberosRealm, at: int, request: APRequest, seen: set[bytes]
) -> KerberosVerdict:
    try:
        client, session_key, expires = unpack(open_box(service_key, request.ticket))
        name, stamp = unpack(open_box(session_key, request.authenticator))
    except ValueError:
        return KerberosVerdict(False, "bad ticket")
    if at > int.from_bytes(expires, "big"):
        return KerberosVerdict(False, "expired ticket")
    if name != client or name != request.client.encode():
        return KerberosVerdict(False, "bad authenticator")
    if abs(at - int.from_bytes(stamp, "big")) > realm.skew:
        return KerberosVerdict(False, "clock skew")
    if request.authenticator in seen:
        return KerberosVerdict(False, "replayed authenticator")
    seen.add(request.authenticator)
    return KerberosVerdict(True, "accepted")


def kerberos_serve(
    realm: KerberosRealm, service: str, arrivals: Iterable[tuple[int, APRequest]]
) -> tuple[KerberosVerdict, ...]:
    """Check requests arriving at ``service``, each as ``(time, request)``, in order.

    The service opens the ticket with its own key, then the authenticator
    with the session key inside. It rejects a ticket past its expiry, an
    authenticator for a different client, a timestamp outside the skew,
    and any authenticator already in its replay cache.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> realm = protocols.kerberos_realm({"alice": "pw"}, ["files"], seed=1)
    >>> ticket = protocols.kerberos_login(realm, "alice", "pw", "files", now=0).ticket
    >>> request = protocols.kerberos_ap_request(ticket, now=5)
    >>> [v.reason for v in protocols.kerberos_serve(realm, "files", [(6, request), (7, request)])]
    ['accepted', 'replayed authenticator']
    """
    service_key = _lookup(realm.service_keys, service, "service")
    seen: set[bytes] = set()
    return tuple(_verdict(service_key, realm, at, request, seen) for at, request in arrivals)
