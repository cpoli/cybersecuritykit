"""Amplification hell: bandwidth amplification factors of UDP protocols (Rossow, 2014).

A UDP server answers whoever the source address claims to be, so an attacker
who forges the victim's address makes the server send its response to the
victim. If the response is much larger than the request, the server is an
*amplifier*. Rossow measured fourteen protocols and defined the *bandwidth
amplification factor* from UDP payload lengths:

.. math::

    \\text{BAF} = \\frac{\\text{len}(\\text{UDP payload of the responses})}
                       {\\text{len}(\\text{UDP payload of the request})}, \\qquad
    B_\\text{victim} = \\text{BAF} \\cdot B_\\text{attacker}.

NTP's ``monlist`` command, which lists the last 600 clients of a server,
reached a BAF of 556.9 averaged over all amplifiers; it carried the record
attacks of early 2014. Smurf (1998) was the same arithmetic with ICMP and a
broadcast address, and :func:`~cybersecuritykit.network.systems.smurf.smurf_attack`
models it. The defence that removes every amplifier at once is source-address
validation at the attacker's network (BCP 38).

The teaching version takes the published factors as data, measures one
factor from DNS messages encoded byte for byte, and computes bandwidths; it
sends nothing and contacts no server.

References
----------
C. Rossow, "Amplification hell: revisiting network protocols for DDoS
abuse", Network and Distributed System Security Symposium (NDSS), 2014.
US-CERT Alert TA14-017A, "UDP-based amplification attacks", January 2014.
P. Ferguson and D. Senie, "Network ingress filtering", RFC 2827 (BCP 38),
May 2000.
"""

from types import MappingProxyType

from cybersecuritykit import _validation
from cybersecuritykit.network.core.base import AmplificationResult, ReflectionResult
from cybersecuritykit.network.utils.addresses import host_address
from cybersecuritykit.network.utils.dns_wire import dns_query, dns_response

__all__ = [
    "AMPLIFICATION_FACTORS",
    "bandwidth_amplification",
    "dns_amplification",
    "reflection_attack",
]

AMPLIFICATION_FACTORS = MappingProxyType(
    {
        "snmp": 6.3,
        "ntp": 556.9,
        "dns": 28.7,
        "netbios": 3.8,
        "ssdp": 30.8,
        "chargen": 358.8,
        "qotd": 140.3,
        "bittorrent": 3.8,
        "kad": 16.3,
        "quake": 63.9,
        "steam": 5.5,
    }
)
"""Rossow's (2014) bandwidth amplification factors, averaged over all amplifiers found.

``"snmp"`` is SNMP v2 ``GetBulk``, ``"ntp"`` the ``monlist`` command and
``"dns"`` an ``ANY`` query to an open resolver.
"""


def bandwidth_amplification(
    protocol: str, request_bytes: int, response_bytes: int
) -> AmplificationResult:
    """The BAF of a request of ``request_bytes`` answered by ``response_bytes``.

    Parameters
    ----------
    protocol : str
        A label for the protocol.
    request_bytes : int
        UDP payload bytes of the request, at least 1.
    response_bytes : int
        UDP payload bytes of all responses together.

    Returns
    -------
    AmplificationResult

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> network.bandwidth_amplification("qotd", 1, 140).factor
    140.0
    """
    _validation.integer(request_bytes, "request_bytes", 1)
    _validation.integer(response_bytes, "response_bytes")
    return AmplificationResult(
        protocol, request_bytes, response_bytes, response_bytes / request_bytes
    )


def dns_amplification(name: str = "big.example.test", *, records: int = 60) -> AmplificationResult:
    """Measure the BAF of a query for ``name`` answered with ``records`` A records.

    Both messages are built in RFC 1035 wire format by
    :func:`~cybersecuritykit.network.utils.dns_wire.dns_query` and
    :func:`~cybersecuritykit.network.utils.dns_wire.dns_response`; each record
    adds 16 bytes to the response.

    Parameters
    ----------
    name : str, optional
        A name under ``.test``.
    records : int, optional
        A records in the answer, 1 to 255.

    Returns
    -------
    AmplificationResult

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> round(network.dns_amplification(records=60).factor, 1)
    29.2
    """
    _validation.integer(records, "records", 1)
    if records > 255:
        raise ValueError("records must be at most 255")
    query = dns_query(0, name)
    response = dns_response(0, name, [host_address(2, i) for i in range(records)])
    return bandwidth_amplification("dns", len(query), len(response))


def reflection_attack(
    protocol: str | AmplificationResult = "ntp",
    *,
    uplink: float = 1e6,
    reflectors: int = 1000,
) -> ReflectionResult:
    """The bandwidth a reflection attack through ``reflectors`` amplifiers delivers.

    Parameters
    ----------
    protocol : str or AmplificationResult, optional
        A key of :data:`AMPLIFICATION_FACTORS`, or a measured factor.
    uplink : float, optional
        Bits per second of spoofed requests the attacker can send.
    reflectors : int, optional
        Amplifiers the requests are spread over evenly.

    Returns
    -------
    ReflectionResult

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> network.reflection_attack("ntp", uplink=1e6).victim_bandwidth / 1e6
    556.9
    """
    if isinstance(protocol, AmplificationResult):
        name, factor = protocol.protocol, protocol.factor
    elif protocol in AMPLIFICATION_FACTORS:
        name, factor = protocol, AMPLIFICATION_FACTORS[protocol]
    else:
        raise ValueError(f"protocol must be one of {sorted(AMPLIFICATION_FACTORS)}")
    _validation.positive(uplink, "uplink")
    _validation.integer(reflectors, "reflectors", 1)
    victim = uplink * factor
    return ReflectionResult(name, factor, uplink, reflectors, victim / reflectors, victim)
