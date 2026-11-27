r"""Boolean masking (Goubin and Patarin, Chari et al., 1999) and its second-order attack.

DPA works because the device handles a key-dependent value :math:`y`
directly. Masking splits it into shares, :math:`y = (y \oplus m) \oplus m`
with a fresh uniform :math:`m` on every run, so that each share alone is
independent of :math:`y` and every first-order statistic of the trace is flat.
Chari, Jutla, Rao and Rohatgi showed that the price is only
statistical: an attacker who combines the two samples where the shares leak,

.. math::

   c = (T[a] - \overline{T[a]})(T[b] - \overline{T[b]}),
   \qquad \mathbb{E}[c] = -\tfrac12 \bigl(\mathrm{HW}(y) - 4\bigr)

for Hamming-weight leakage, recovers a correlation with :math:`\mathrm{HW}(y)`
again, at a cost that grows exponentially with the masking order. The
masked device is
:func:`~cybersecuritykit.sidechannel.systems.power.aes_power_traces` with
``masked=True``.
"""

from cybersecuritykit import _validation
from cybersecuritykit.sidechannel.core.base import KeyByteResult, PowerTraces
from cybersecuritykit.sidechannel.systems.power import _check_byte
from cybersecuritykit.sidechannel.utils.statistics import centered, hamming_weight, pearson
from cybersecuritykit.symmetric.systems.aes import AES_SBOX

__all__: list[str] = ["second_order_cpa"]


def second_order_cpa(
    traces: PowerTraces, byte: int, *, points: tuple[int, int] | None = None
) -> KeyByteResult:
    """Correlation attack on the centred product of two samples.

    Parameters
    ----------
    traces : ~cybersecuritykit.sidechannel.core.base.PowerTraces
        Traces of a first-order masked device.
    byte : int
        Key-byte position, 0 to 15.
    points : tuple of int and int, optional
        The two samples to combine; by default ``(byte, 16 + byte)``, where
        the mask and the masked S-box output leak.

    Returns
    -------
    ~cybersecuritykit.sidechannel.core.base.KeyByteResult
        Each guess scores :math:`|\\rho|` between the combined sample and
        :math:`\\mathrm{HW}(S(p \\oplus k))`.

    Examples
    --------
    >>> from cybersecuritykit import sidechannel
    >>> traces = sidechannel.aes_power_traces(bytes(range(16)), 2000, noise=0.3, masked=True)
    >>> sidechannel.second_order_cpa(traces, 2).key_byte
    2
    """
    _check_byte(byte)
    a, b = (byte, 16 + byte) if points is None else points
    for index in (a, b):
        _validation.integer(index, "points")
        if index >= traces.samples:
            raise ValueError("points must be sample indices inside the trace")
    if a == b:
        raise ValueError("points must be two different samples")
    combined = [
        x * y
        for x, y in zip(
            centered([t[a] for t in traces.traces]),
            centered([t[b] for t in traces.traces]),
            strict=True,
        )
    ]
    scores = tuple(
        abs(pearson([hamming_weight(AES_SBOX[p[byte] ^ k]) for p in traces.plaintexts], combined))
        for k in range(256)
    )
    return KeyByteResult(
        key_byte=max(range(256), key=scores.__getitem__), scores=scores, traces=traces.count
    )
