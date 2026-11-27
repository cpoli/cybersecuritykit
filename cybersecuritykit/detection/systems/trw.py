"""Jung, Paxson, Berger and Balakrishnan's threshold random walk.

A scanner probes hosts that mostly do not answer; a benign host mostly
connects to hosts that do. Jung et al. (2004) treated each first contact
of a source as a Bernoulli trial and ran Wald's sequential probability
ratio test on the outcomes, which decides after four or five attempts on
average, far fewer than a fixed-count threshold needs.
"""

import math

from cybersecuritykit import _validation
from cybersecuritykit.detection.core.base import TrwDecision, TrwExpectation, TrwResult
from cybersecuritykit.detection.systems.flows import ESTABLISHED_STATES, flows
from cybersecuritykit.detection.utils.inputs import check_traffic
from cybersecuritykit.network.core.base import Traffic

__all__ = ["threshold_random_walk", "trw_expected_attempts"]


def _check(theta0: float, theta1: float, alpha: float, beta: float) -> None:
    for value, name in ((theta0, "theta0"), (theta1, "theta1"), (alpha, "alpha"), (beta, "beta")):
        _validation.probability(value, name)
        if value in (0, 1):
            raise ValueError(f"{name} must be strictly between 0 and 1")
    if theta1 >= theta0:
        raise ValueError("theta1 must be below theta0: scanners succeed less often")
    if alpha >= beta:
        raise ValueError("alpha must be below beta")


def threshold_random_walk(
    traffic: Traffic,
    *,
    theta0: float = 0.8,
    theta1: float = 0.2,
    alpha: float = 0.01,
    beta: float = 0.99,
) -> TrwResult:
    """Classify each source as scanner or benign from its first contacts.

    For every source, take its connections to hosts it had not contacted
    before, in time order. A TCP attempt succeeds when the connection was
    established, a UDP one when it was answered. After each outcome
    :math:`Y_i` the likelihood ratio becomes

    .. math::

        \\Lambda \\leftarrow \\Lambda\\,\\frac{P(Y_i \\mid H_1)}{P(Y_i \\mid H_0)},
        \\qquad P(Y_i = 1 \\mid H_k) = \\theta_k,

    and the walk stops as a scanner at :math:`\\Lambda \\ge \\eta_1 = \\beta/\\alpha`
    or as benign at :math:`\\Lambda \\le \\eta_0 = (1-\\beta)/(1-\\alpha)`.

    Parameters
    ----------
    traffic : Traffic
    theta0, theta1 : float, optional
        Success probability of a first contact by a benign host and by a scanner.
    alpha, beta : float, optional
        Target false-positive and detection probabilities.

    Returns
    -------
    TrwResult

    References
    ----------
    J. Jung, V. Paxson, A. W. Berger and H. Balakrishnan, "Fast portscan
    detection using sequential hypothesis testing", *IEEE Symposium on
    Security and Privacy*, 211-225, 2004.

    Examples
    --------
    >>> from cybersecuritykit import detection, network
    >>> targets = [network.host_address(2, i) for i in range(20, 40)]
    >>> scan = network.scan_traffic("198.51.100.7", targets, [445], seed=1)
    >>> result = detection.threshold_random_walk(scan)
    >>> result.scanners, result.decisions[0].attempts
    (('198.51.100.7',), 4)
    """
    check_traffic(traffic)
    _check(theta0, theta1, alpha, beta)
    eta1 = beta / alpha
    eta0 = (1 - beta) / (1 - alpha)
    contacts: dict[str, list[tuple[bool, str]]] = {}
    seen: dict[str, set[str]] = {}
    for flow in flows(traffic):
        if flow.protocol == "icmp":
            continue
        hosts = seen.setdefault(flow.orig, set())
        if flow.resp in hosts:
            continue
        hosts.add(flow.resp)
        if flow.protocol == "tcp":
            success = flow.state in ESTABLISHED_STATES
        else:
            success = flow.state == "SF"
        contacts.setdefault(flow.orig, []).append((success, flow.label))
    decisions = []
    for source in sorted(contacts):
        ratio = 1.0
        outcomes: list[bool] = []
        ratios: list[float] = []
        decision = "pending"
        for success, _ in contacts[source]:
            ratio *= theta1 / theta0 if success else (1 - theta1) / (1 - theta0)
            outcomes.append(success)
            ratios.append(ratio)
            if ratio >= eta1:
                decision = "scanner"
                break
            if ratio <= eta0:
                decision = "benign"
                break
        decisions.append(
            TrwDecision(source, tuple(outcomes), tuple(ratios), decision, contacts[source][0][1])
        )
    return TrwResult(tuple(decisions), eta0, eta1)


def trw_expected_attempts(
    theta0: float = 0.8, theta1: float = 0.2, alpha: float = 0.01, beta: float = 0.99
) -> TrwExpectation:
    """Wald's approximation to the mean number of attempts before a decision.

    .. math::

        E[N \\mid H_1] = \\frac{\\beta \\ln \\eta_1 + (1-\\beta) \\ln \\eta_0}
        {\\theta_1 \\ln\\frac{\\theta_1}{\\theta_0}
        + (1-\\theta_1) \\ln\\frac{1-\\theta_1}{1-\\theta_0}}

    and likewise for :math:`H_0` with :math:`\\alpha` and :math:`\\theta_0`.

    Returns
    -------
    TrwExpectation
        :math:`E[N \\mid H_1]` (scanner) and :math:`E[N \\mid H_0]` (benign).

    Examples
    --------
    With the default parameters either verdict takes between five and six
    attempts on average:

    >>> from cybersecuritykit import detection
    >>> expected = detection.trw_expected_attempts()
    >>> round(expected.scanner, 1), round(expected.benign, 1)
    (5.4, 5.4)
    """
    _check(theta0, theta1, alpha, beta)
    ln1 = math.log(beta / alpha)
    ln0 = math.log((1 - beta) / (1 - alpha))
    success = math.log(theta1 / theta0)
    failure = math.log((1 - theta1) / (1 - theta0))
    scanner = (beta * ln1 + (1 - beta) * ln0) / (theta1 * success + (1 - theta1) * failure)
    benign = (alpha * ln1 + (1 - alpha) * ln0) / (theta0 * success + (1 - theta0) * failure)
    return TrwExpectation(scanner, benign)
