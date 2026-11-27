r"""Template attacks (Chari, Rao and Rohatgi, CHES 2002).

An attacker who owns a copy of the device, with a key she chooses, can
*profile* it: for every value :math:`x` of the targeted intermediate she
estimates the mean :math:`\mu_x` of the trace at a few points of interest and
the noise covariance :math:`\Sigma`. Against the victim, each key guess
:math:`k` predicts :math:`x = p \oplus k` for every trace :math:`t`, and the
guesses are ranked by the Gaussian log-likelihood

.. math::

   \ell(k) = -\tfrac12 \sum_t (t - \mu_{p \oplus k})^\top \Sigma^{-1} (t - \mu_{p \oplus k}),

the optimal distinguisher when the noise really is Gaussian. A handful of
attack traces then does what DPA needs hundreds for.

Here the intermediate is the AddRoundKey output byte, whose value drives two
samples of :func:`~cybersecuritykit.sidechannel.systems.power.aes_power_traces`
(its own Hamming weight and that of its S-box output), and the covariance is
pooled over all 256 classes.
"""

from cybersecuritykit import _validation
from cybersecuritykit.sidechannel.core.base import KeyByteResult, PowerTraces, Templates
from cybersecuritykit.sidechannel.systems.power import _check_byte, _check_key
from cybersecuritykit.sidechannel.utils.statistics import inverse, mean, variance

__all__: list[str] = ["build_templates", "template_attack"]


def build_templates(traces: PowerTraces, key: bytes, byte: int, *, points: int = 2) -> Templates:
    """Profile one key byte on a device whose key is known.

    The points of interest are the ``points`` samples whose class means vary
    most across the 256 values of :math:`p \\oplus k`.

    Parameters
    ----------
    traces : ~cybersecuritykit.sidechannel.core.base.PowerTraces
        Profiling traces, enough that every one of the 256 values occurs.
    key : bytes
        The 16-byte key of the profiling device.
    byte : int
        Key-byte position, 0 to 15.
    points : int, default 2
        Number of points of interest, at least 1 and at most the trace length.

    Returns
    -------
    ~cybersecuritykit.sidechannel.core.base.Templates

    Raises
    ------
    ValueError
        Some value never occurs in the profiling set, or the pooled
        covariance is singular.

    Examples
    --------
    >>> from cybersecuritykit import sidechannel
    >>> profile = sidechannel.aes_power_traces(bytes(16), 3000, seed=1)
    >>> sidechannel.build_templates(profile, bytes(16), 0).points
    (0, 16)
    """
    _check_key(key)
    _check_byte(byte)
    _validation.integer(points, "points", minimum=1)
    if points > traces.samples:
        raise ValueError("points must not exceed the trace length")
    classes: list[list[tuple[float, ...]]] = [[] for _ in range(256)]
    for p, t in zip(traces.plaintexts, traces.traces, strict=True):
        classes[p[byte] ^ key[byte]].append(t)
    if any(not c for c in classes):
        raise ValueError("every one of the 256 values needs at least one profiling trace")
    class_means = [[mean(column) for column in zip(*c, strict=True)] for c in classes]
    spread = [variance([m[s] for m in class_means]) for s in range(traces.samples)]
    chosen = tuple(sorted(sorted(range(traces.samples), key=lambda s: -spread[s])[:points]))
    means = tuple(tuple(m[s] for s in chosen) for m in class_means)
    covariance = [[0.0] * points for _ in range(points)]
    for value, c in enumerate(classes):
        for t in c:
            d = [t[s] - mu for s, mu in zip(chosen, means[value], strict=True)]
            for i in range(points):
                for j in range(points):
                    covariance[i][j] += d[i] * d[j]
    scale = max(traces.count - 256, 1)
    precision = inverse([[v / scale for v in row] for row in covariance])
    return Templates(
        byte=byte,
        points=chosen,
        means=means,
        precision=tuple(tuple(row) for row in precision),
        profiling_traces=traces.count,
    )


def template_attack(templates: Templates, traces: PowerTraces) -> KeyByteResult:
    """Rank the guesses for one key byte of the victim by template log-likelihood.

    Parameters
    ----------
    templates : ~cybersecuritykit.sidechannel.core.base.Templates
        From :func:`build_templates`.
    traces : ~cybersecuritykit.sidechannel.core.base.PowerTraces
        Attack traces of the victim device, with known plaintexts.

    Returns
    -------
    ~cybersecuritykit.sidechannel.core.base.KeyByteResult
        Scores are log-likelihoods up to a common constant.

    Examples
    --------
    >>> from cybersecuritykit import sidechannel
    >>> profile = sidechannel.aes_power_traces(bytes(16), 3000, seed=1)
    >>> templates = sidechannel.build_templates(profile, bytes(16), 5)
    >>> victim = sidechannel.aes_power_traces(bytes(range(16)), 10, seed=2)
    >>> sidechannel.template_attack(templates, victim).key_byte
    5
    """
    byte, chosen, means, prec = (
        templates.byte,
        templates.points,
        templates.means,
        templates.precision,
    )
    observed = [
        (p[byte], [t[s] for s in chosen])
        for p, t in zip(traces.plaintexts, traces.traces, strict=True)
    ]
    size = len(chosen)
    scores: list[float] = []
    for k in range(256):
        total = 0.0
        for value, x in observed:
            d = [a - b for a, b in zip(x, means[value ^ k], strict=True)]
            total -= 0.5 * sum(d[i] * prec[i][j] * d[j] for i in range(size) for j in range(size))
        scores.append(total)
    return KeyByteResult(
        key_byte=max(range(256), key=scores.__getitem__), scores=tuple(scores), traces=traces.count
    )
