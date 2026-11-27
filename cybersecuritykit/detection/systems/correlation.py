"""Valdes and Skinner's probabilistic alert correlation.

A deployment of several sensors reports one attack many times: a network
monitor sees the scan, a host monitor the failed logins, and each repeats
itself per packet or per host. Valdes and Skinner (2001) fused such reports
by scoring the similarity of each new alert to the open meta-alerts,
feature by feature, and joining the best match if the overall similarity
cleared a threshold. A per-feature *minimum similarity* lets a feature
veto a match outright.
"""

import math
from collections.abc import Iterable, Mapping

from cybersecuritykit import _validation
from cybersecuritykit.detection.core.base import Alert, CorrelationResult, MetaAlert
from cybersecuritykit.detection.utils.inputs import check_alerts

__all__ = ["ALERT_FEATURES", "alert_similarity", "correlate_alerts"]

ALERT_FEATURES = ("src", "dst", "dport", "kind", "time")
"""Alert features compared by :func:`alert_similarity`."""

_WEIGHTS = {"src": 3.0, "dst": 2.0, "dport": 1.0, "kind": 1.0, "time": 2.0}


def _address(a: str, b: str) -> float:
    if a == b:
        return 1.0
    return 0.5 if a.rsplit(".", 1)[0] == b.rsplit(".", 1)[0] else 0.0


def _features(a: Alert, b: Alert, tau: float) -> dict[str, float]:
    return {
        "src": _address(a.src, b.src),
        "dst": _address(a.dst, b.dst),
        "dport": float(a.dport == b.dport),
        "kind": float(a.kind == b.kind),
        "time": math.exp(-abs(a.time - b.time) / tau),
    }


def _check_table(
    table: Mapping[str, float] | None, name: str, default: dict[str, float]
) -> dict[str, float]:
    if table is None:
        return default
    out = dict(default)
    for key, value in table.items():
        if key not in ALERT_FEATURES:
            raise ValueError(f"{name} keys must be in {ALERT_FEATURES}")
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
            raise ValueError(f"{name} values must be non-negative numbers")
        out[key] = float(value)
    return out


def alert_similarity(
    a: Alert,
    b: Alert,
    *,
    weights: Mapping[str, float] | None = None,
    minimums: Mapping[str, float] | None = None,
    tau: float = 60.0,
) -> float:
    """Weighted similarity of two alerts, in [0, 1].

    Addresses score 1 when equal and 0.5 in the same /24; port and kind
    score 1 when equal; times score :math:`e^{-|\\Delta t|/\\tau}`. The
    overall score is the weighted mean, or 0 when any feature falls below
    its minimum.

    Parameters
    ----------
    a, b : Alert
    weights : mapping of str to float, optional
        Per-feature weights, overriding the defaults for the keys given.
    minimums : mapping of str to float, optional
        Per-feature minimum similarities; none by default.
    tau : float, optional
        Time scale in seconds.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> a = detection.Alert(0.0, "198.51.100.7", "203.0.113.10", 22, "scan", "snort")
    >>> b = detection.Alert(0.0, "198.51.100.7", "203.0.113.11", 22, "scan", "bro")
    >>> round(detection.alert_similarity(a, b), 3)
    0.889
    >>> detection.alert_similarity(a, b, minimums={"dst": 1.0})
    0.0
    """
    check_alerts((a, b))
    _validation.positive(tau, "tau")
    weight = _check_table(weights, "weights", _WEIGHTS)
    minimum = _check_table(minimums, "minimums", {})
    total = sum(weight.values())
    if total == 0:
        raise ValueError("weights must not all be zero")
    scores = _features(a, b, tau)
    if any(scores[key] < value for key, value in minimum.items()):
        return 0.0
    return sum(weight[key] * scores[key] for key in ALERT_FEATURES) / total


def correlate_alerts(
    alerts: Iterable[Alert],
    *,
    threshold: float = 0.6,
    weights: Mapping[str, float] | None = None,
    minimums: Mapping[str, float] | None = None,
    tau: float = 60.0,
) -> CorrelationResult:
    """Fuse an alert stream into meta-alerts, greedily, in time order.

    Each alert joins the meta-alert holding its most similar member, if that
    similarity reaches ``threshold``, and otherwise opens a new one.

    Parameters
    ----------
    alerts : iterable of Alert
    threshold : float, optional
        Minimum similarity to join, in [0, 1].
    weights, minimums, tau
        As in :func:`alert_similarity`.

    Returns
    -------
    CorrelationResult

    References
    ----------
    A. Valdes and K. Skinner, "Probabilistic alert correlation", *Recent
    Advances in Intrusion Detection (RAID 2001)*, LNCS 2212, 54-68, 2001.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> stream = [detection.Alert(float(t), "198.51.100.7", f"203.0.113.{10 + t}", 22,
    ...                           "scan", "snort") for t in range(5)]
    >>> stream.append(detection.Alert(9.0, "192.0.2.50", "203.0.113.80", 80, "web", "bro"))
    >>> result = detection.correlate_alerts(stream)
    >>> len(result.meta_alerts), result.reduction
    (2, 0.6666666666666667)
    """
    stream = sorted(check_alerts(alerts), key=lambda alert: alert.time)
    _validation.probability(threshold, "threshold")
    groups: list[list[Alert]] = []
    for alert in stream:
        best, score = -1, -1.0
        for i, group in enumerate(groups):
            similarity = max(
                alert_similarity(alert, member, weights=weights, minimums=minimums, tau=tau)
                for member in group
            )
            if similarity > score:
                best, score = i, similarity
        if best >= 0 and score >= threshold:
            groups[best].append(alert)
        else:
            groups.append([alert])
    return CorrelationResult(tuple(MetaAlert(tuple(group)) for group in groups), threshold)
