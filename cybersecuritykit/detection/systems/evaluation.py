"""How detectors fool their evaluators: McHugh's artifacts and the closed world.

McHugh (2000) dissected the DARPA 1998 and 1999 evaluation data and found
that its synthetic background traffic differed from its attacks in ways no
real network would reproduce, so a detector could score well by learning
the simulation rather than the attacks. Sommer and Paxson (2010) argued
that machine learning for intrusion detection faces a closed-world problem:
a model of "normal" built from one window of traffic calls everything new
an attack, and real networks produce new benign behaviour every day.

Both are shown here on flows of synthetic traces. :func:`one_feature_rule`
learns which values of a single flow feature mark attacks; it is perfect
on a lab trace with an artifact and useless once the artifact is gone.
:func:`closed_world_detector` learns the services seen in training and
alarms on any other.
"""

from collections.abc import Iterable

from cybersecuritykit.detection.core.base import ClosedWorldResult, FeatureRule, Flow
from cybersecuritykit.detection.systems.roc import confusion

__all__ = ["FLOW_FEATURES", "closed_world_detector", "flow_feature", "one_feature_rule"]

FLOW_FEATURES = ("orig_block", "resp_port", "protocol", "state")
"""Flow features :func:`one_feature_rule` can learn from."""


def _check_flows(values: Iterable[Flow], name: str) -> tuple[Flow, ...]:
    records = tuple(values)
    if not records:
        raise ValueError(f"{name} must not be empty")
    for record in records:
        if not isinstance(record, Flow):
            raise TypeError(f"{name} must hold Flow records")
    return records


def flow_feature(flow: Flow, feature: str) -> str:
    """One feature of a flow, as a string.

    ``orig_block`` is the originator's /24, the others are the flow fields.

    Examples
    --------
    >>> from cybersecuritykit import detection, network
    >>> scan = network.scan_traffic("198.51.100.7", ["203.0.113.10"], [22], seed=1)
    >>> flow, = detection.flows(scan)
    >>> detection.flow_feature(flow, "orig_block"), detection.flow_feature(flow, "state")
    ('198.51.100.0/24', 'REJ')
    """
    if not isinstance(flow, Flow):
        raise TypeError("flow must be a Flow record")
    if feature not in FLOW_FEATURES:
        raise ValueError(f"feature must be one of {FLOW_FEATURES}")
    if feature == "orig_block":
        return flow.orig.rsplit(".", 1)[0] + ".0/24"
    return str(getattr(flow, feature))


def one_feature_rule(train: Iterable[Flow], test: Iterable[Flow], feature: str) -> FeatureRule:
    """Learn the values of one feature that mark attacks, and test them.

    A value is an attack value when more training flows with it are attacks
    than benign. A flow is flagged when its value is an attack value.

    Parameters
    ----------
    train, test : iterable of Flow
        Labelled flows; neither may be empty.
    feature : str
        One of :data:`FLOW_FEATURES`.

    Returns
    -------
    FeatureRule

    References
    ----------
    J. McHugh, "Testing intrusion detection systems: a critique of the 1998
    and 1999 DARPA intrusion detection system evaluations as performed by
    Lincoln Laboratory", *ACM Transactions on Information and System
    Security* 3(4), 262-294, 2000.

    Examples
    --------
    >>> from cybersecuritykit import detection, network
    >>> lab = detection.flows(network.merge_traffic(
    ...     network.benign_traffic(20.0, 2.0, seed=1),
    ...     network.scan_traffic("198.51.100.7", ["203.0.113.10"], range(1, 21), seed=2)))
    >>> rule = detection.one_feature_rule(lab, lab, "orig_block")
    >>> sorted(rule.attack_values), rule.train.tpr, rule.train.fpr
    (['198.51.100.0/24'], 1.0, 0.0)
    """
    training = _check_flows(train, "train")
    testing = _check_flows(test, "test")
    if feature not in FLOW_FEATURES:
        raise ValueError(f"feature must be one of {FLOW_FEATURES}")
    votes: dict[str, int] = {}
    for flow in training:
        value = flow_feature(flow, feature)
        votes[value] = votes.get(value, 0) + (1 if flow.is_attack else -1)
    marked = frozenset(value for value, vote in votes.items() if vote > 0)

    def score(records: tuple[Flow, ...]) -> tuple[list[bool], list[bool]]:
        flagged = [flow_feature(flow, feature) in marked for flow in records]
        return flagged, [flow.is_attack for flow in records]

    return FeatureRule(feature, marked, confusion(*score(training)), confusion(*score(testing)))


def _service(flow: Flow) -> str:
    return f"{flow.resp}:{flow.resp_port}/{flow.protocol}"


def closed_world_detector(train: Iterable[Flow], test: Iterable[Flow]) -> ClosedWorldResult:
    """A novelty detector: alarm on any service not seen in benign training flows.

    A service is a responder address, port and protocol.

    Parameters
    ----------
    train, test : iterable of Flow
        Training and test flows; only benign training flows build the model.

    Returns
    -------
    ClosedWorldResult

    References
    ----------
    R. Sommer and V. Paxson, "Outside the closed world: on using machine
    learning for network intrusion detection", *IEEE Symposium on Security
    and Privacy*, 305-316, 2010.

    Examples
    --------
    >>> from cybersecuritykit import detection, network
    >>> week1 = detection.flows(network.benign_traffic(60.0, 2.0, servers=2, seed=1))
    >>> week2 = detection.flows(network.benign_traffic(60.0, 2.0, servers=6, seed=2))
    >>> result = detection.closed_world_detector(week1, week2)
    >>> result.confusion.tp, result.confusion.fp > 0
    (0, True)
    """
    training = _check_flows(train, "train")
    testing = _check_flows(test, "test")
    known = frozenset(_service(flow) for flow in training if not flow.is_attack)
    flagged = [_service(flow) not in known for flow in testing]
    novel = sorted({_service(f) for f in testing if not f.is_attack and _service(f) not in known})
    return ClosedWorldResult(
        known, confusion(flagged, [flow.is_attack for flow in testing]), tuple(novel)
    )
