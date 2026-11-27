"""The TLS renegotiation attack (Ray and Dispensa, 2009) and its fix (RFC 5746).

TLS lets either side start a new handshake inside an established
connection, for example when a server asks for a client certificate only
after it sees which page is requested. The server then treats the
application data before and after the renegotiation as one stream from
one client. Nothing tied the new handshake to the old one, so an attacker
M could:

1. open a TLS connection of her own to the server and send a prefix,
2. hold the victim's ClientHello and forward its whole handshake through
   her encrypted connection, where the server sees it as a renegotiation,
3. step aside: the victim's request is appended to M's prefix, and the
   server credits both to the authenticated victim.

The victim's handshake is an honest *initial* handshake from its own
point of view; only the server sees two. RFC 5746 adds a
``renegotiation_info`` extension: each ClientHello carries the client's
``verify_data`` from the previous handshake on that connection (empty on
the first). The server, which remembers M's ``verify_data``, sees the
victim's empty value and aborts.
"""

import hashlib
import hmac
import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED, EXAMPLE_DOMAIN
from cybersecuritykit.protocols.core.base import RenegotiationResult
from cybersecuritykit.protocols.utils.symmetric import pack
from cybersecuritykit.protocols.utils.trace import transcript

__all__: list[str] = ["tls_renegotiation"]

_PREFIX = b"GET /transfer?to=mallory&amount=1000 HTTP/1.1\r\nX-Ignore: "
_REQUEST = b"GET /transfer?to=bob&amount=10 HTTP/1.1\r\nCookie: session=alice\r\n\r\n"


def _verify_data(master: bytes, role: bytes, hello: bytes) -> bytes:
    return hmac.new(master, pack(role, hello), hashlib.sha256).digest()[:12]


def tls_renegotiation(
    *,
    secure_renegotiation: bool = False,
    attacker: bool = True,
    prefix: bytes = _PREFIX,
    request: bytes = _REQUEST,
    seed: int = DEFAULT_SEED,
) -> RenegotiationResult:
    """Splice an attacker's prefix in front of a victim's request by renegotiation.

    Parameters
    ----------
    secure_renegotiation : bool, default False
        Both sides implement RFC 5746's ``renegotiation_info`` binding.
    attacker : bool, default True
        Put the splicing attacker on the path; otherwise the client connects
        directly and the server sees one ordinary handshake.
    prefix : bytes
        What the attacker sends before handing over the connection. The
        default ends in an unterminated header that swallows the victim's
        request line.
    request : bytes
        The victim's request, sent after its handshake.
    seed : int
        Seeds the handshake master secrets.

    Returns
    -------
    RenegotiationResult
        The bytes the server attributes to the authenticated client, and
        whether the prefix was injected or the server aborted.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> result = protocols.tls_renegotiation()
    >>> result.injected, result.server_stream.startswith(b"GET /transfer?to=mallory")
    (True, True)
    >>> protocols.tls_renegotiation(secure_renegotiation=True).aborted
    True

    References
    ----------
    M. Ray and S. Dispensa, "Renegotiating TLS", PhoneFactor, 4 November
    2009. E. Rescorla, M. Ray, S. Dispensa and N. Oskov, "Transport Layer
    Security (TLS) renegotiation indication extension", RFC 5746, 2010.
    """
    _validation.byte_string(prefix, "prefix")
    _validation.byte_string(request, "request")
    _validation.seed(seed)
    rng = random.Random(seed)
    server = f"bank.{EXAMPLE_DOMAIN}"
    ext = ', renegotiation_info("")' if secure_renegotiation else ""
    if not attacker:
        messages = [
            ("C", "S", f"ClientHello {server}{ext}"),
            ("S", "C", "ServerHello, Certificate, CertificateRequest"),
            ("C", "S", "Certificate(alice), Finished"),
            ("C", "S", "[request]"),
        ]
        return RenegotiationResult(request, False, False, transcript(messages))
    # M's own handshake: the server stores M's client verify_data.
    m_hello = pack(b"ClientHello", server.encode(), rng.randbytes(32))
    m_verify = _verify_data(rng.randbytes(48), b"client", m_hello)
    messages = [
        ("C", "M", f"ClientHello {server}{ext} (held)"),
        ("M", "S", f"ClientHello {server}{ext}"),
        ("S", "M", "ServerHello, Certificate, Finished"),
        ("M", "S", "[prefix]"),
        ("M", "S", "HelloRequest accepted; [ClientHello from C]"),
    ]
    # The victim, on what it thinks is its first handshake, sends an empty
    # verify_data; the server expects M's.
    if secure_renegotiation and not hmac.compare_digest(b"", m_verify):
        messages.append(("S", "M", "alert: renegotiation_info mismatch"))
        return RenegotiationResult(b"", False, True, transcript(messages))
    messages += [
        ("S", "C", "ServerHello, Certificate, CertificateRequest (via M)"),
        ("C", "S", "Certificate(alice), Finished (via M)"),
        ("C", "S", "[request]"),
    ]
    return RenegotiationResult(prefix + request, bool(prefix), False, transcript(messages))
