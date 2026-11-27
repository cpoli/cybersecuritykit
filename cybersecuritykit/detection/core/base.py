"""Frozen record and result dataclasses for :mod:`cybersecuritykit.detection`.

Detectors here read the synthetic traces of
:mod:`cybersecuritykit.network.systems.traffic` and the synthetic audit logs
and system-call traces of this subpackage. Every record keeps its ground-truth
``label``, so each detector can be scored against the truth.
"""

from dataclasses import dataclass, field

from cybersecuritykit import _validation
from cybersecuritykit.network.core.base import Packet

__all__: list[str] = [
    "FLOW_STATES",
    "Alert",
    "AuditRecord",
    "BaseRateResult",
    "BroEvent",
    "BroResult",
    "ClosedWorldResult",
    "Confusion",
    "CorrelationResult",
    "CusumResult",
    "DenningResult",
    "EvasionResult",
    "FeatureRule",
    "Flow",
    "HoneypotResult",
    "IsolationForest",
    "IsolationNode",
    "Match",
    "MetaAlert",
    "NgramModel",
    "NgramScore",
    "PatternAutomaton",
    "PolygraphSignature",
    "Profile",
    "RocCurve",
    "SearchResult",
    "SnortResult",
    "SnortRule",
    "SyscallTrace",
    "TrwDecision",
    "TrwExpectation",
    "TrwResult",
]

FLOW_STATES = ("S0", "REJ", "S1", "SF", "RSTO", "RSTR", "OTH")
"""Connection states of a :class:`Flow`, after Bro's ``conn.log``.

``S0`` a SYN with no answer; ``REJ`` a SYN answered by a reset; ``S1``
answered by a SYN-ACK and not closed; ``SF`` closed by FINs from both sides
(for UDP and ICMP: answered); ``RSTO`` and ``RSTR`` answered and then reset
by the originator or the responder; ``OTH`` a TCP flow first seen mid-stream.
"""


@dataclass(frozen=True)
class Confusion:
    """Counts of a detector's decisions against the ground truth.

    Attributes
    ----------
    tp, fp, tn, fn : int
        True and false positives, true and false negatives.
    """

    tp: int
    fp: int
    tn: int
    fn: int

    @property
    def tpr(self) -> float:
        """Detection rate ``tp / (tp + fn)``; zero when there are no attacks."""
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 0.0

    @property
    def fpr(self) -> float:
        """False-alarm rate ``fp / (fp + tn)``; zero when there is no benign case."""
        return self.fp / (self.fp + self.tn) if self.fp + self.tn else 0.0

    @property
    def precision(self) -> float:
        """Share of alarms that are real, ``tp / (tp + fp)``; one with no alarms."""
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 1.0

    @property
    def accuracy(self) -> float:
        """Share of correct decisions; one for an empty test."""
        total = self.tp + self.fp + self.tn + self.fn
        return (self.tp + self.tn) / total if total else 1.0


@dataclass(frozen=True)
class RocCurve:
    """A receiver operating characteristic: detection against false alarms.

    Attributes
    ----------
    thresholds : tuple of float
        Decreasing; the detector alarms when its score is at least the
        threshold. The first is ``inf`` (no alarms).
    fpr, tpr : tuple of float
        False-alarm and detection rate at each threshold, from (0, 0) to (1, 1).
    auc : float
        Area under the curve, by the trapezoid rule.
    """

    thresholds: tuple[float, ...]
    fpr: tuple[float, ...]
    tpr: tuple[float, ...]
    auc: float


@dataclass(frozen=True)
class BaseRateResult:
    """Axelsson's Bayesian reading of an alarm.

    Attributes
    ----------
    base_rate : float
        Prior probability that an event is an intrusion.
    tpr, fpr : float
        Detection and false-alarm rates of the detector.
    p_intrusion_given_alarm : float
        The Bayesian detection rate :math:`P(I \\mid A)`.
    p_benign_given_quiet : float
        :math:`P(\\neg I \\mid \\neg A)`.
    false_per_true : float
        Expected false alarms per true alarm, ``inf`` if the detector never
        fires on an intrusion.
    """

    base_rate: float
    tpr: float
    fpr: float
    p_intrusion_given_alarm: float
    p_benign_given_quiet: float
    false_per_true: float


@dataclass(frozen=True)
class Match:
    """One occurrence of a pattern in a text.

    Attributes
    ----------
    start : int
        Offset of the first byte of the occurrence.
    pattern : bytes
        The pattern found.
    """

    start: int
    pattern: bytes


@dataclass(frozen=True)
class SearchResult:
    """Every match of a search, and what it cost.

    Attributes
    ----------
    matches : tuple of Match
        Sorted by end offset, then by start offset.
    steps : int
        Byte comparisons (Boyer-Moore and the naive search) or automaton
        transitions, failure moves included (Aho-Corasick).
    text_length : int
        Length of the searched text.
    """

    matches: tuple[Match, ...]
    steps: int
    text_length: int

    @property
    def starts(self) -> tuple[int, ...]:
        """The start offsets of :attr:`matches`."""
        return tuple(match.start for match in self.matches)


@dataclass(frozen=True)
class PatternAutomaton:
    """Aho and Corasick's pattern-matching machine.

    State 0 is the root of the trie of patterns.

    Attributes
    ----------
    patterns : tuple of bytes
        The keywords, in the order given.
    goto : tuple of dict
        ``goto[s][byte]`` is the trie child of state ``s``.
    fail : tuple of int
        The failure function: the state for the longest proper suffix of
        ``s``'s string that is also a trie prefix.
    output : tuple of tuple of int
        Indices into :attr:`patterns` recognized on entering each state.
    """

    patterns: tuple[bytes, ...]
    goto: tuple[dict[int, int], ...] = field(hash=False)
    fail: tuple[int, ...]
    output: tuple[tuple[int, ...], ...]

    @property
    def states(self) -> int:
        """Number of states, one more than the trie's edges."""
        return len(self.goto)


@dataclass(frozen=True)
class SnortRule:
    """One rule in the subset of Snort's language this package parses.

    Attributes
    ----------
    action : str
        ``"alert"``.
    protocol : str
        ``"tcp"``, ``"udp"``, ``"icmp"`` or ``"ip"`` (any).
    src, dst : str
        ``"any"``, an address or a CIDR prefix in an RFC 5737 block.
    sport, dport : str
        ``"any"``, a port, or a range ``lo:hi`` with either end optional.
    msg : str
        The alert text.
    contents : tuple of bytes
        Byte strings that must all occur in the payload.
    nocase : tuple of bool
        Per content, whether case is ignored.
    flags : str
        TCP flags that must be set exactly, or empty for any.
    sid : int
        The rule's identifier.
    """

    action: str
    protocol: str
    src: str
    sport: str
    dst: str
    dport: str
    msg: str
    contents: tuple[bytes, ...] = ()
    nocase: tuple[bool, ...] = ()
    flags: str = ""
    sid: int = 0


@dataclass(frozen=True)
class Alert:
    """An alarm raised by a sensor, with the ground truth of what caused it.

    Attributes
    ----------
    time : float
        When it fired.
    src, dst : str
        Addresses of the offending packet or connection.
    dport : int
        Its destination port.
    kind : str
        What the sensor saw: a rule's ``msg`` or a notice name.
    sensor : str
        The detector that fired, such as ``"snort"`` or ``"bro"``.
    label : str
        Ground-truth label of the traffic behind the alert.
    """

    time: float
    src: str
    dst: str
    dport: int
    kind: str
    sensor: str
    label: str = "benign"

    def __post_init__(self) -> None:
        _validation.integer(self.dport, "dport")

    @property
    def is_attack(self) -> bool:
        """Whether the traffic behind the alert was not benign."""
        return self.label != "benign"


@dataclass(frozen=True)
class SnortResult:
    """Alerts from running Snort-like rules over a trace.

    Attributes
    ----------
    alerts : tuple of Alert
        One per packet and matching rule, in time order.
    packets : int
        Packets inspected.
    header_matches : int
        Packet-rule pairs whose header test passed and so needed a content search.
    steps : int
        Boyer-Moore byte comparisons spent on content searches.
    """

    alerts: tuple[Alert, ...]
    packets: int
    header_matches: int
    steps: int


@dataclass(frozen=True)
class Flow:
    """A bidirectional connection summary, one line of Bro's ``conn.log``.

    Attributes
    ----------
    orig, resp : str
        Originator (sender of the first packet) and responder.
    orig_port, resp_port : int
        Their ports.
    protocol : str
        ``"tcp"``, ``"udp"`` or ``"icmp"``.
    start, end : float
        Times of the first and last packet.
    packets : int
        Packets in both directions.
    orig_bytes, resp_bytes : int
        Payload bytes each side sent.
    state : str
        One of :data:`FLOW_STATES`.
    label : str
        Ground truth: the label of the flow's first packet.
    payload : bytes
        The originator's first non-empty payload, or empty.
    """

    orig: str
    resp: str
    orig_port: int
    resp_port: int
    protocol: str
    start: float
    end: float
    packets: int
    orig_bytes: int
    resp_bytes: int
    state: str
    label: str
    payload: bytes = b""

    @property
    def is_attack(self) -> bool:
        """Whether the flow's label is not ``"benign"``."""
        return self.label != "benign"


@dataclass(frozen=True)
class BroEvent:
    """One event from Bro's event engine, handed to the policy layer.

    Attributes
    ----------
    time : float
        When the event was generated.
    name : str
        Such as ``"connection_established"`` or ``"http_request"``.
    flow : Flow
        The connection it belongs to.
    detail : str
        Event-specific text: the request URI, or empty.
    """

    time: float
    name: str
    flow: Flow
    detail: str = ""


@dataclass(frozen=True)
class BroResult:
    """Events and notices from running Bro's two layers over a trace.

    Attributes
    ----------
    connections : tuple of Flow
        The connections the event engine tracked.
    events : tuple of BroEvent
        In time order.
    notices : tuple of Alert
        What the policy scripts reported.
    """

    connections: tuple[Flow, ...]
    events: tuple[BroEvent, ...]
    notices: tuple[Alert, ...]


@dataclass(frozen=True)
class EvasionResult:
    """Ptacek and Newsham's overlapping-segment ambiguity, from both ends.

    Attributes
    ----------
    packets : tuple of Packet
        The segments the attacker sent.
    nids_policy, host_policy : str
        How each end resolves overlaps: ``"first"`` or ``"last"``.
    normalized : bool
        Whether a traffic normalizer removed the ambiguity in transit.
    nids_stream, host_stream : bytes
        What each end reassembled.
    detected : bool
        Whether the signature occurs in the monitor's stream.
    delivered : bool
        Whether it occurs in the host's stream.
    """

    packets: tuple[Packet, ...]
    nids_policy: str
    host_policy: str
    normalized: bool
    nids_stream: bytes
    host_stream: bytes
    detected: bool
    delivered: bool

    @property
    def evaded(self) -> bool:
        """The host received the signature and the monitor did not see it."""
        return self.delivered and not self.detected


@dataclass(frozen=True)
class AuditRecord:
    """One login session in a synthetic audit trail.

    Attributes
    ----------
    day : int
        Day of the trail, from zero.
    user : str
        The account, such as ``"user03"``.
    hour : float
        Login time of day, 0 to 24.
    cpu : float
        CPU seconds used.
    files : int
        Files opened.
    failures : int
        Failed logins before this session.
    label : str
        ``"normal"``, or ``"masquerader"`` if someone else used the account.
    """

    day: int
    user: str
    hour: float
    cpu: float
    files: int
    failures: int
    label: str = "normal"

    @property
    def is_attack(self) -> bool:
        """Whether the session was a masquerader's."""
        return self.label != "normal"


@dataclass(frozen=True)
class Profile:
    """Denning's statistical profile of one metric for one subject.

    Attributes
    ----------
    user : str
        The subject.
    metric : str
        A numeric :class:`AuditRecord` field.
    mean, std : float
        Of the metric over the training sessions.
    sessions : int
        Training sessions seen.
    """

    user: str
    metric: str
    mean: float
    std: float
    sessions: int

    def bounds(self, d: float) -> tuple[float, float]:
        """The confidence interval ``mean ± d·std`` of the mean-and-deviation model."""
        return self.mean - d * self.std, self.mean + d * self.std


@dataclass(frozen=True)
class DenningResult:
    """Sessions flagged by Denning's mean-and-standard-deviation model.

    Attributes
    ----------
    profiles : tuple of Profile
        One per user and metric, learned from the training sessions.
    d : float
        Width of the interval in standard deviations.
    flagged : tuple of AuditRecord
        Test sessions with at least one metric outside its interval.
    confusion : Confusion
        Against the ``label`` of the test sessions.
    """

    profiles: tuple[Profile, ...]
    d: float
    flagged: tuple[AuditRecord, ...]
    confusion: Confusion


@dataclass(frozen=True)
class SyscallTrace:
    """The system calls one run of a toy daemon made, in order.

    Attributes
    ----------
    calls : tuple of str
        Call names such as ``"open"`` and ``"read"``.
    label : str
        ``"normal"`` or ``"exploited"``.
    """

    calls: tuple[str, ...]
    label: str = "normal"


@dataclass(frozen=True)
class NgramModel:
    """Forrest's database of normal behaviour for one program.

    Attributes
    ----------
    n : int
        Window length.
    method : str
        ``"pairs"`` (the 1996 lookahead pairs) or ``"sequences"`` (whole windows).
    entries : frozenset of tuple
        ``(call, offset, later_call)`` triples for pairs, or windows of ``n``
        calls for sequences.
    """

    n: int
    method: str
    entries: frozenset[tuple[str | int, ...]]

    def __len__(self) -> int:
        return len(self.entries)


@dataclass(frozen=True)
class NgramScore:
    """How far a trace strays from a :class:`NgramModel`.

    Attributes
    ----------
    mismatches : int
        Pairs or windows not in the database.
    checked : int
        Pairs or windows examined.
    anomalous_windows : int
        Windows with at least one mismatch.
    """

    mismatches: int
    checked: int
    anomalous_windows: int

    @property
    def rate(self) -> float:
        """``mismatches / checked``, zero for an empty check."""
        return self.mismatches / self.checked if self.checked else 0.0


@dataclass(frozen=True)
class CusumResult:
    """Wang, Zhang and Shin's SYN-FIN CUSUM over a trace.

    Attributes
    ----------
    times : tuple of float
        End of each observation interval.
    syns, fins : tuple of int
        Connection openings and closings counted in each interval.
    x : tuple of float
        Normalized difference :math:`X_n = (\\text{SYN}_n - \\text{FIN}_n)/\\bar F_n`.
    statistic : tuple of float
        The CUSUM :math:`y_n`.
    drift, threshold : float
        The parameters :math:`a` and :math:`N`.
    alarm_time : float or None
        End of the first interval with :math:`y_n > N`.
    """

    times: tuple[float, ...]
    syns: tuple[int, ...]
    fins: tuple[int, ...]
    x: tuple[float, ...]
    statistic: tuple[float, ...]
    drift: float
    threshold: float
    alarm_time: float | None

    @property
    def detected(self) -> bool:
        """Whether the statistic crossed the threshold."""
        return self.alarm_time is not None


@dataclass(frozen=True)
class TrwDecision:
    """Threshold random walk verdict on one source.

    Attributes
    ----------
    source : str
        The remote host.
    outcomes : tuple of bool
        Success of each first-contact attempt, in time order, up to the decision.
    ratios : tuple of float
        The likelihood ratio after each outcome.
    decision : str
        ``"scanner"``, ``"benign"`` or ``"pending"``.
    label : str
        Ground truth: the label of the source's first flow.
    """

    source: str
    outcomes: tuple[bool, ...]
    ratios: tuple[float, ...]
    decision: str
    label: str

    @property
    def attempts(self) -> int:
        """First contacts observed before the walk stopped."""
        return len(self.outcomes)


@dataclass(frozen=True)
class TrwResult:
    """Threshold random walk over every source of a trace.

    Attributes
    ----------
    decisions : tuple of TrwDecision
        One per source that initiated TCP connections, sorted by source.
    eta0, eta1 : float
        The lower (benign) and upper (scanner) thresholds.
    """

    decisions: tuple[TrwDecision, ...]
    eta0: float
    eta1: float

    @property
    def scanners(self) -> tuple[str, ...]:
        """Sources declared scanners."""
        return tuple(d.source for d in self.decisions if d.decision == "scanner")


@dataclass(frozen=True)
class TrwExpectation:
    """Wald's approximation to the mean length of a threshold random walk.

    Attributes
    ----------
    scanner : float
        Expected first contacts before a decision when the source scans.
    benign : float
        Expected first contacts before a decision when the source is benign.
    """

    scanner: float
    benign: float


@dataclass(frozen=True)
class MetaAlert:
    """Alerts fused by probabilistic correlation into one incident.

    Attributes
    ----------
    alerts : tuple of Alert
        Members, in time order.
    """

    alerts: tuple[Alert, ...]

    @property
    def sources(self) -> tuple[str, ...]:
        """Distinct source addresses, sorted."""
        return tuple(sorted({a.src for a in self.alerts}))

    @property
    def targets(self) -> tuple[str, ...]:
        """Distinct destination addresses, sorted."""
        return tuple(sorted({a.dst for a in self.alerts}))

    @property
    def sensors(self) -> tuple[str, ...]:
        """Distinct sensors that contributed, sorted."""
        return tuple(sorted({a.sensor for a in self.alerts}))

    @property
    def start(self) -> float:
        """Time of the first member."""
        return self.alerts[0].time

    @property
    def end(self) -> float:
        """Time of the last member."""
        return self.alerts[-1].time


@dataclass(frozen=True)
class CorrelationResult:
    """Valdes and Skinner's fusion of an alert stream.

    Attributes
    ----------
    meta_alerts : tuple of MetaAlert
        Ordered by first member.
    threshold : float
        Minimum overall similarity to join a meta-alert.
    """

    meta_alerts: tuple[MetaAlert, ...]
    threshold: float

    @property
    def alerts(self) -> int:
        """Alerts in the input stream."""
        return sum(len(m.alerts) for m in self.meta_alerts)

    @property
    def reduction(self) -> float:
        """``1 - meta_alerts / alerts``: the share of reports an analyst is spared."""
        return 1 - len(self.meta_alerts) / self.alerts if self.alerts else 0.0


@dataclass(frozen=True)
class PolygraphSignature:
    """A signature for a polymorphic worm, scored on both pools.

    Attributes
    ----------
    kind : str
        ``"longest"`` (one substring), ``"conjunction"`` (all tokens, any
        order) or ``"subsequence"`` (all tokens, in order).
    tokens : tuple of bytes
        The invariant substrings, in the order they occur in the first sample.
    false_negatives : float
        Share of the suspicious pool the signature misses.
    false_positives : float
        Share of the benign pool it matches.
    """

    kind: str
    tokens: tuple[bytes, ...]
    false_negatives: float
    false_positives: float


@dataclass(frozen=True)
class IsolationNode:
    """A node of an isolation tree.

    Attributes
    ----------
    size : int
        Training points that reached the node.
    feature : int
        Split coordinate, or -1 at a leaf.
    split : float
        Points with ``x[feature] < split`` go left.
    left, right : IsolationNode or None
        Children; both ``None`` at a leaf.
    """

    size: int
    feature: int = -1
    split: float = 0.0
    left: "IsolationNode | None" = None
    right: "IsolationNode | None" = None


@dataclass(frozen=True)
class IsolationForest:
    """Liu, Ting and Zhou's ensemble of random isolation trees.

    Attributes
    ----------
    trees : tuple of IsolationNode
        The roots.
    sample_size : int
        Points drawn, without replacement, to grow each tree (:math:`\\psi`).
    height_limit : int
        :math:`\\lceil \\log_2 \\psi \\rceil`.
    dimensions : int
        Coordinates per point.
    """

    trees: tuple[IsolationNode, ...]
    sample_size: int
    height_limit: int
    dimensions: int


@dataclass(frozen=True)
class HoneypotResult:
    """What a set of decoy hosts saw.

    Attributes
    ----------
    decoys : tuple of str
        Addresses that run no service anyone should use.
    alerts : tuple of Alert
        One per packet sent to a decoy.
    sources : tuple of str
        Distinct hosts that touched a decoy, sorted.
    confusion : Confusion
        Per host that opened a connection: it is flagged if it touched a
        decoy, and is an attacker if any connection it opened is not benign.
    """

    decoys: tuple[str, ...]
    alerts: tuple[Alert, ...]
    sources: tuple[str, ...]
    confusion: Confusion


@dataclass(frozen=True)
class FeatureRule:
    """A one-feature classifier of flows: alarm on a set of feature values.

    Attributes
    ----------
    feature : str
        Which flow feature it reads.
    attack_values : frozenset of str
        Values seen more often in attacks than in benign flows during training.
    train : Confusion
        On the training flows.
    test : Confusion
        On the test flows.
    """

    feature: str
    attack_values: frozenset[str]
    train: Confusion
    test: Confusion


@dataclass(frozen=True)
class ClosedWorldResult:
    """A novelty detector trained on one week and run on the next.

    Attributes
    ----------
    known : frozenset of str
        Services, as ``"resp:port/protocol"``, seen in benign training flows.
    confusion : Confusion
        Over the test flows: a flow to an unknown service is an alarm.
    novel_benign : tuple of str
        Benign services in the test window the model had never seen, sorted.
    """

    known: frozenset[str]
    confusion: Confusion
    novel_benign: tuple[str, ...]
