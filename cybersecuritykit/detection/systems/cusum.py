"""Wang, Zhang and Shin's SYN-FIN CUSUM: detecting a SYN flood at the edge.

In normal TCP traffic almost every connection that opens also closes, so
the count of SYNs and the count of FINs and RSTs track each other. A SYN
flood opens connections that never close. Wang, Zhang and Shin (2002)
normalized the difference by the recent closing rate and ran Page's (1954)
cumulative-sum test on it, so the alarm needs no model of the traffic
volume and fires within a few intervals of a flood's start.
"""

import math

from cybersecuritykit import _validation
from cybersecuritykit.detection.core.base import CusumResult
from cybersecuritykit.detection.systems.flows import flows
from cybersecuritykit.detection.utils.inputs import check_traffic
from cybersecuritykit.network.core.base import Traffic

__all__ = ["syn_fin_cusum"]

_CLOSED = ("SF", "RSTO", "RSTR", "REJ")


def syn_fin_cusum(
    traffic: Traffic,
    *,
    interval: float = 1.0,
    drift: float = 0.5,
    threshold: float = 2.0,
    smoothing: float = 0.1,
) -> CusumResult:
    """Run the non-parametric CUSUM on the SYN-FIN difference of a trace.

    Each TCP connection counts one SYN in the interval it opened and, if it
    closed (or was rejected), one FIN in the interval it ended. With
    :math:`\\bar F_n` an exponentially weighted average of past FIN counts
    (at least 1),

    .. math::

        X_n = \\frac{\\text{SYN}_n - \\text{FIN}_n}{\\bar F_{n-1}}, \\qquad
        y_n = \\max(0,\\; y_{n-1} + X_n - a),

    and the alarm is raised at the first :math:`y_n > N`.

    Parameters
    ----------
    traffic : Traffic
    interval : float, optional
        Observation period in seconds.
    drift : float, optional
        :math:`a`, the upper bound of :math:`X_n` in normal operation.
    threshold : float, optional
        :math:`N`.
    smoothing : float, optional
        Weight of the newest interval in :math:`\\bar F_n`, in (0, 1].

    Returns
    -------
    CusumResult

    References
    ----------
    H. Wang, D. Zhang and K. G. Shin, "Detecting SYN flooding attacks",
    *IEEE INFOCOM*, 1530-1539, 2002. E. S. Page, "Continuous inspection
    schemes", *Biometrika* 41, 100-115, 1954.

    Examples
    --------
    >>> from cybersecuritykit import detection, network
    >>> normal = network.benign_traffic(30.0, 10.0, seed=1)
    >>> flood = network.syn_flood_traffic("203.0.113.10", start=20.0, duration=5.0,
    ...                                   rate=50.0, seed=2)
    >>> detection.syn_fin_cusum(normal).detected
    False
    >>> result = detection.syn_fin_cusum(network.merge_traffic(normal, flood))
    >>> 20.0 < result.alarm_time <= 22.0
    True
    """
    check_traffic(traffic)
    _validation.positive(interval, "interval")
    _validation.positive(drift, "drift")
    _validation.positive(threshold, "threshold")
    _validation.probability(smoothing, "smoothing")
    if smoothing == 0:
        raise ValueError("smoothing must be above 0")
    bins = max(1, math.ceil((traffic.end - traffic.start) / interval))
    syns = [0] * bins
    fins = [0] * bins

    def slot(t: float) -> int:
        return min(bins - 1, int((t - traffic.start) / interval))

    for flow in flows(traffic):
        if flow.protocol != "tcp" or flow.state == "OTH":
            continue
        syns[slot(flow.start)] += 1
        if flow.state in _CLOSED:
            fins[slot(flow.end)] += 1
    average = 1.0
    y = 0.0
    alarm = None
    xs, ys, times = [], [], []
    for n in range(bins):
        x = (syns[n] - fins[n]) / average
        y = max(0.0, y + x - drift)
        end = traffic.start + (n + 1) * interval
        xs.append(x)
        ys.append(y)
        times.append(end)
        if alarm is None and y > threshold:
            alarm = end
        average = max(1.0, (1 - smoothing) * average + smoothing * fins[n])
    return CusumResult(
        tuple(times), tuple(syns), tuple(fins), tuple(xs), tuple(ys), drift, threshold, alarm
    )
