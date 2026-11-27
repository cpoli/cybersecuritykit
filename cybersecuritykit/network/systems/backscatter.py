"""Backscatter analysis: measuring spoofed floods from a network telescope (2001).

A victim of a flood with random forged sources answers each packet, with a
SYN-ACK, a RST or an ICMP error, to the forged address. Those replies, the
*backscatter*, are spread uniformly over the IPv4 space. Moore, Voelker and
Savage watched a /8, one 256th of all addresses, and saw a 256th of every
such victim's replies; scaling up gave the attack rate:

.. math::

    \\hat R = \\frac{2^{32}}{n} \\cdot \\frac{\\text{observed}}{T},

where :math:`n` is the number of monitored addresses and :math:`T` the
observation time. Over three weeks in February 2001 they inferred more than
12,000 attacks on more than 5,000 targets.

The estimate assumes uniform spoofing and that the victim answers every
packet; the ``reply`` parameter shows how a victim that answers only some
of them biases it low. Spoofed sources here are 32-bit integers drawn and
counted, never addresses on a network.

References
----------
D. Moore, G. M. Voelker and S. Savage, "Inferring Internet denial-of-service
activity", Proc. 10th USENIX Security Symposium, 2001, pp. 9-22.
"""

import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.network.core.base import BackscatterResult
from cybersecuritykit.network.utils.addresses import check_time

__all__ = ["backscatter"]


def backscatter(
    *,
    attack_rate: float = 1000.0,
    duration: float = 60.0,
    telescope_bits: int = 8,
    reply: float = 1.0,
    seed: int = DEFAULT_SEED,
) -> BackscatterResult:
    """Estimate a flood's rate from the victim's replies that reach a telescope.

    The telescope is the block of addresses whose top ``telescope_bits`` bits
    are zero.

    Parameters
    ----------
    attack_rate : float, optional
        Spoofed packets per second reaching the victim.
    duration : float, optional
        Observation time in seconds.
    telescope_bits : int, optional
        The telescope is one :math:`/k` of the address space, 0 to 24.
    reply : float, optional
        Probability that the victim answers an attack packet.
    seed : int, optional
        Seed of the forged source addresses.

    Returns
    -------
    BackscatterResult
        The observed replies and the scaled-up rate estimate.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> network.backscatter(attack_rate=10.0, duration=6.0, telescope_bits=0).estimated_rate
    10.0
    """
    _validation.positive(attack_rate, "attack_rate")
    check_time(duration, "duration")
    _validation.integer(telescope_bits, "telescope_bits")
    if telescope_bits > 24:
        raise ValueError("telescope_bits must be at most 24")
    _validation.probability(reply, "reply")
    _validation.seed(seed)
    rng = random.Random(seed)
    sent = round(attack_rate * duration)
    shift = 32 - telescope_bits
    observed = 0
    for _ in range(sent):
        source = rng.getrandbits(32)
        if rng.random() < reply and source >> shift == 0:
            observed += 1
    estimated = observed * 2**telescope_bits / duration
    return BackscatterResult(
        attack_rate,
        duration,
        telescope_bits,
        sent,
        observed,
        estimated,
        abs(estimated - attack_rate) / attack_rate,
    )
