"""The base-rate fallacy: why a rare attack drowns in false alarms.

Axelsson (2000) applied Bayes' theorem to intrusion detection. When
intrusions are rare, the probability that an alarm is real,
:math:`P(I \\mid A)`, is governed by the false-alarm rate far more than by
the detection rate: a detector that catches everything but misfires once in
a hundred thousand events is still wrong a third of the time at a base rate
of two in a hundred thousand.
"""

from cybersecuritykit import _validation
from cybersecuritykit.detection.core.base import BaseRateResult

__all__ = ["bayesian_detection_rate", "required_false_alarm_rate"]


def bayesian_detection_rate(base_rate: float, tpr: float, fpr: float) -> BaseRateResult:
    """Bayes' theorem applied to an alarm.

    .. math::

        P(I \\mid A) = \\frac{P(I)\\,P(A \\mid I)}
        {P(I)\\,P(A \\mid I) + P(\\neg I)\\,P(A \\mid \\neg I)}

    Parameters
    ----------
    base_rate : float
        :math:`P(I)`, in [0, 1].
    tpr : float
        :math:`P(A \\mid I)`.
    fpr : float
        :math:`P(A \\mid \\neg I)`.

    Returns
    -------
    BaseRateResult
        With :math:`P(I \\mid A) = 0` when the detector never alarms and
        :math:`P(\\neg I \\mid \\neg A) = 1` when it always does.

    References
    ----------
    S. Axelsson, "The base-rate fallacy and the difficulty of intrusion
    detection", *ACM Transactions on Information and System Security* 3(3),
    186-205, 2000.

    Examples
    --------
    Axelsson's running example: two intrusive audit records in a hundred
    thousand, and a perfect detection rate.

    >>> from cybersecuritykit import detection
    >>> result = detection.bayesian_detection_rate(2e-5, 1.0, 1e-5)
    >>> round(result.p_intrusion_given_alarm, 3)
    0.667
    """
    _validation.probability(base_rate, "base_rate")
    _validation.probability(tpr, "tpr")
    _validation.probability(fpr, "fpr")
    true_alarms = base_rate * tpr
    false_alarms = (1 - base_rate) * fpr
    alarms = true_alarms + false_alarms
    true_quiet = (1 - base_rate) * (1 - fpr)
    quiet = true_quiet + base_rate * (1 - tpr)
    if true_alarms:
        per_true = false_alarms / true_alarms
    else:
        per_true = float("inf") if false_alarms else 0.0
    return BaseRateResult(
        base_rate=base_rate,
        tpr=tpr,
        fpr=fpr,
        p_intrusion_given_alarm=true_alarms / alarms if alarms else 0.0,
        p_benign_given_quiet=true_quiet / quiet if quiet else 1.0,
        false_per_true=per_true,
    )


def required_false_alarm_rate(base_rate: float, tpr: float, target: float) -> float:
    """The false-alarm rate at which :math:`P(I \\mid A)` reaches ``target``.

    Solving Bayes' theorem for the false-alarm rate gives
    :math:`\\mathrm{fpr} = \\mathrm{tpr}\\,B\\,(1 - t) / (t\\,(1 - B))`.

    Parameters
    ----------
    base_rate : float
        :math:`B`, strictly between 0 and 1.
    tpr : float
        The detection rate, in [0, 1].
    target : float
        The desired :math:`P(I \\mid A)`, in (0, 1].

    Returns
    -------
    float
        Possibly above 1, meaning any detector with this ``tpr`` meets the target.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> detection.required_false_alarm_rate(2e-5, 1.0, 0.5) < 2.1e-5
    True
    """
    _validation.probability(base_rate, "base_rate")
    _validation.probability(tpr, "tpr")
    _validation.probability(target, "target")
    if not 0 < base_rate < 1:
        raise ValueError("base_rate must be strictly between 0 and 1")
    if target == 0:
        raise ValueError("target must be above 0")
    return tpr * base_rate * (1 - target) / (target * (1 - base_rate))
