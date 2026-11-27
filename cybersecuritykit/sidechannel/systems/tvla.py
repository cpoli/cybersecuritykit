r"""Test vector leakage assessment (Goodwill, Jun, Jaffe and Rohatgi, 2011).

Instead of mounting every known attack, an evaluator asks one question: does
the device's power depend on its data at all? TVLA records one set of traces
with a fixed plaintext and one with random plaintexts, interleaved, and runs
Welch's t-test at every sample:

.. math::

   t = \frac{\bar x_F - \bar x_R}{\sqrt{s^2_F / n_F + s^2_R / n_R}},

where :math:`F` is the fixed set and :math:`R` the random one.

A sample with :math:`|t| > 4.5` fails the test. The test is non-specific: it
says *that* a device leaks, not how to exploit it, and a first-order
masked device passes it while still falling to the second-order attack in
:mod:`~cybersecuritykit.sidechannel.systems.masking`.
"""

from cybersecuritykit import _validation
from cybersecuritykit.sidechannel.core.base import PowerTraces, TVLAResult
from cybersecuritykit.sidechannel.utils.statistics import welch_t

__all__: list[str] = ["TVLA_THRESHOLD", "tvla"]

#: The conventional pass/fail bound on :math:`|t|`.
TVLA_THRESHOLD = 4.5


def tvla(
    fixed: PowerTraces, random: PowerTraces, *, threshold: float = TVLA_THRESHOLD
) -> TVLAResult:
    """Fixed-versus-random Welch t-test at every sample.

    Parameters
    ----------
    fixed : ~cybersecuritykit.sidechannel.core.base.PowerTraces
        Traces of one repeated plaintext, at least two.
    random : ~cybersecuritykit.sidechannel.core.base.PowerTraces
        Traces of random plaintexts, at least two, with the same number of
        samples.
    threshold : float, default 4.5
        The bound on :math:`|t|`.

    Returns
    -------
    ~cybersecuritykit.sidechannel.core.base.TVLAResult

    Examples
    --------
    >>> from cybersecuritykit import sidechannel
    >>> key = bytes(range(16))
    >>> fixed = sidechannel.aes_power_traces(key, 200, fixed=bytes(16), seed=1)
    >>> random = sidechannel.aes_power_traces(key, 200, seed=2)
    >>> sidechannel.tvla(fixed, random).leaks
    True
    """
    if not isinstance(fixed, PowerTraces) or not isinstance(random, PowerTraces):
        raise TypeError("fixed and random must be PowerTraces")
    if fixed.count < 2 or random.count < 2:
        raise ValueError("each set needs at least two traces")
    if fixed.samples != random.samples:
        raise ValueError("fixed and random traces must have the same number of samples")
    _validation.positive(threshold, "threshold")
    t = tuple(
        welch_t([tr[s] for tr in fixed.traces], [tr[s] for tr in random.traces])
        for s in range(fixed.samples)
    )
    return TVLAResult(t=t, threshold=float(threshold))
