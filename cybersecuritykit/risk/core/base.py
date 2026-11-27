"""Frozen result dataclasses for :mod:`cybersecuritykit.risk`."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

__all__ = [
    "AdviceValue",
    "AttackGraph",
    "AttackGraphEdge",
    "AttackScenario",
    "AttackTreeResult",
    "BAGNode",
    "BAGResult",
    "BasicEvent",
    "BreachFit",
    "CVSSResult",
    "EPSSResult",
    "Exploit",
    "FAIRResult",
    "FaultTreeResult",
    "FreeRidingResult",
    "Gate",
    "GordonLoebResult",
    "InsuranceResult",
    "InterdependentSecurityResult",
    "KillChainResult",
    "LossExpectancy",
    "SafeguardValue",
    "StackelbergResult",
    "SyntheticVulnerability",
    "TargetPayoffs",
    "Threat",
    "VulnerabilityWindow",
]

GATE_KINDS = ("and", "or")


def _freeze(result: object, *names: str) -> None:
    """Replace dict fields of a frozen result with read-only views of copies."""
    for name in names:
        object.__setattr__(result, name, MappingProxyType(dict(getattr(result, name))))


@dataclass(frozen=True)
class BasicEvent:
    """A leaf of a fault tree or an attack tree: a component failure or an attacker step.

    Attributes
    ----------
    name : str
        Non-empty label; probabilities and costs are looked up by it.
    """

    name: str

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("event name must be a non-empty string")


@dataclass(frozen=True)
class Gate:
    """An AND or OR gate over sub-trees.

    Attributes
    ----------
    kind : str
        ``"and"`` (every child must occur) or ``"or"`` (any child suffices).
    children : tuple of BasicEvent or Gate
        At least one sub-tree; a list is converted to a tuple.
    """

    kind: str
    children: tuple[BasicEvent | Gate, ...]

    def __post_init__(self) -> None:
        if self.kind not in GATE_KINDS:
            raise ValueError(f"gate kind must be one of {GATE_KINDS}")
        children = tuple(self.children)
        if not children or not all(isinstance(c, (BasicEvent, Gate)) for c in children):
            raise ValueError("a gate needs at least one BasicEvent or Gate child")
        object.__setattr__(self, "children", children)


@dataclass(frozen=True)
class FaultTreeResult:
    """Probability of a fault tree's top event.

    Attributes
    ----------
    probability : float
        Exact probability of the top event with independent basic events.
    rare_event_bound : float
        The sum of the cut sets' probabilities, the classical upper bound and
        approximation, capped at 1.
    cut_sets : tuple of frozenset of str
        The minimal cut sets, smallest first.
    events : tuple of str
        The basic events in alphabetical order.
    """

    probability: float
    rare_event_bound: float
    cut_sets: tuple[frozenset[str], ...]
    events: tuple[str, ...]


@dataclass(frozen=True)
class AttackScenario:
    """One way to reach the root of an attack tree: a minimal set of leaves.

    Attributes
    ----------
    leaves : frozenset of str
        The attacker steps, each paid for once.
    cost : float
        The sum of the steps' costs.
    possible : bool
        False if any step is marked impossible.
    """

    leaves: frozenset[str]
    cost: float
    possible: bool


@dataclass(frozen=True)
class AttackTreeResult:
    """The cheapest possible attack in an attack tree.

    Attributes
    ----------
    attack : frozenset of str or None
        Leaves of the cheapest possible scenario, or None if every scenario is impossible.
    cost : float
        Its cost; infinite when there is no possible attack.
    scenarios : tuple of AttackScenario
        Every scenario, cheapest first.
    """

    attack: frozenset[str] | None
    cost: float
    scenarios: tuple[AttackScenario, ...]


@dataclass(frozen=True)
class Threat:
    """A threat to one asset in a FIPS PUB 65 risk analysis.

    Attributes
    ----------
    name : str
        Label of the threat.
    asset_value : float
        Value of the asset at risk.
    exposure_factor : float
        Fraction of the value lost in one occurrence, in [0, 1].
    annual_rate : float
        Expected occurrences per year.
    """

    name: str
    asset_value: float
    exposure_factor: float
    annual_rate: float


@dataclass(frozen=True)
class LossExpectancy:
    """Annual loss expectancy of a set of threats.

    Attributes
    ----------
    single_loss : mapping of str to float
        Single loss expectancy (value times exposure factor) per threat.
    annual_loss : mapping of str to float
        Annual loss expectancy (single loss times annual rate) per threat.
    total : float
        The sum of the annual losses.
    """

    single_loss: Mapping[str, float]
    annual_loss: Mapping[str, float]
    total: float

    def __post_init__(self) -> None:
        _freeze(self, "single_loss", "annual_loss")


@dataclass(frozen=True)
class SafeguardValue:
    """Whether a safeguard pays for itself.

    Attributes
    ----------
    ale_before, ale_after : float
        Annual loss expectancy without and with the safeguard.
    annual_cost : float
        Yearly cost of the safeguard.
    net_benefit : float
        ``ale_before - ale_after - annual_cost``.
    return_on_investment : float
        Net benefit divided by the cost.
    worthwhile : bool
        True when the net benefit is positive.
    """

    ale_before: float
    ale_after: float
    annual_cost: float
    net_benefit: float
    return_on_investment: float
    worthwhile: bool


@dataclass(frozen=True)
class VulnerabilityWindow:
    """Daily course of one vulnerability through its life cycle.

    Attributes
    ----------
    days : tuple of int
        Day indices from the vulnerability's birth.
    unpatched : tuple of int
        Hosts still vulnerable on each day.
    intrusions : tuple of int
        Simulated intrusions on each day.
    peak_day : int
        The day with the most intrusions (the first one on ties).
    after_patch_fraction : float
        Share of intrusions on or after the patch day (0 when there are none).
    """

    days: tuple[int, ...]
    unpatched: tuple[int, ...]
    intrusions: tuple[int, ...]
    peak_day: int
    after_patch_fraction: float


@dataclass(frozen=True)
class Exploit:
    """An atomic attack in an attack graph: preconditions it needs, facts it adds.

    Attributes
    ----------
    name : str
        Label of the exploit.
    preconditions : frozenset of str
        Facts that must hold, such as ``"access:web"``; a set is converted.
    postconditions : frozenset of str
        Facts the exploit makes true; a set is converted.
    """

    name: str
    preconditions: frozenset[str]
    postconditions: frozenset[str]

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("exploit name must be a non-empty string")
        object.__setattr__(self, "preconditions", frozenset(self.preconditions))
        object.__setattr__(self, "postconditions", frozenset(self.postconditions))
        if not self.postconditions:
            raise ValueError(f"exploit {self.name!r} must add at least one fact")


@dataclass(frozen=True)
class AttackGraphEdge:
    """One exploit taking the attacker from one state of an attack graph to another.

    Attributes
    ----------
    source, target : int
        Indices into :attr:`AttackGraph.states`.
    exploit : str
        Name of the exploit.
    """

    source: int
    target: int
    exploit: str


@dataclass(frozen=True)
class AttackGraph:
    """The states an attacker can reach and the exploits between them.

    Attributes
    ----------
    states : tuple of frozenset of str
        Fact sets in breadth-first order; state 0 is the initial one.
    edges : tuple of AttackGraphEdge
        Exploits between states; goal states are not expanded.
    goal_states : tuple of int
        States in which the goal fact holds.
    paths : int
        Number of distinct exploit sequences from state 0 to a goal state.
    reachable : bool
        True if any goal state exists.
    """

    states: tuple[frozenset[str], ...]
    edges: tuple[AttackGraphEdge, ...]
    goal_states: tuple[int, ...]
    paths: int
    reachable: bool


@dataclass(frozen=True)
class GordonLoebResult:
    """Optimal information-security investment in the Gordon-Loeb model.

    Attributes
    ----------
    investment : float
        The investment z* that maximizes the expected net benefit (0 if none pays).
    breach_probability : float
        The breach probability S(z*, v) after investing.
    net_benefit : float
        Expected net benefit ``(v - S(z*, v)) L - z*``.
    bound : float
        ``v L / e``, which z* never reaches for the two breach classes.
    """

    investment: float
    breach_probability: float
    net_benefit: float
    bound: float


@dataclass(frozen=True)
class InterdependentSecurityResult:
    """The two-agent interdependent security game of Kunreuther and Heal.

    Attributes
    ----------
    costs : mapping of str to tuple of float
        Expected cost of (agent 1, agent 2) for each profile ``"II"``, ``"IN"``,
        ``"NI"`` and ``"NN"`` (I = invest, N = do not invest).
    equilibria : tuple of str
        The pure Nash equilibria.
    social_optimum : str
        The profile with the lowest total cost (the first on ties).
    """

    costs: Mapping[str, tuple[float, float]]
    equilibria: tuple[str, ...]
    social_optimum: str

    def __post_init__(self) -> None:
        _freeze(self, "costs")


@dataclass(frozen=True)
class FreeRidingResult:
    """Nash and socially optimal security efforts under one of Varian's technologies.

    Attributes
    ----------
    technology : str
        ``"total effort"``, ``"weakest link"`` or ``"best shot"``.
    nash_efforts, optimal_efforts : tuple of float
        Effort of each player.
    nash_level, optimal_level : float
        Resulting system security level.
    nash_welfare, optimal_welfare : float
        Total benefit minus total cost of effort.
    """

    technology: str
    nash_efforts: tuple[float, ...]
    nash_level: float
    nash_welfare: float
    optimal_efforts: tuple[float, ...]
    optimal_level: float
    optimal_welfare: float


@dataclass(frozen=True)
class CVSSResult:
    """A CVSS v3.1 base score.

    Attributes
    ----------
    vector : str
        The vector string scored.
    metrics : mapping of str to str
        The eight base metrics, such as ``{"AV": "N", ...}``.
    impact, exploitability : float
        The unrounded sub-scores.
    base_score : float
        The base score, rounded up to one decimal.
    severity : str
        ``"None"``, ``"Low"``, ``"Medium"``, ``"High"`` or ``"Critical"``.
    """

    vector: str
    metrics: Mapping[str, str]
    impact: float
    exploitability: float
    base_score: float
    severity: str

    def __post_init__(self) -> None:
        _freeze(self, "metrics")


@dataclass(frozen=True)
class InsuranceResult:
    """Whether a cyber-insurance market exists for correlated risks.

    Attributes
    ----------
    claims : tuple of float
        Probability of each number of claims, 0 to n.
    premium : float
        Premium per firm that covers the claims in all but a fraction epsilon of years.
    willingness_to_pay : float
        Certainty equivalent of the loss for a firm with CARA utility.
    market_exists : bool
        True if the premium does not exceed the willingness to pay.
    """

    claims: tuple[float, ...]
    premium: float
    willingness_to_pay: float
    market_exists: bool


@dataclass(frozen=True)
class FAIRResult:
    """Simulated annual losses of a FAIR risk scenario.

    Attributes
    ----------
    annual_losses : tuple of float
        Total loss in each simulated year.
    mean : float
        Average annual loss.
    percentiles : mapping of int to float
        The 50th, 90th and 99th percentiles of the annual loss.
    """

    annual_losses: tuple[float, ...]
    mean: float
    percentiles: Mapping[int, float]

    def __post_init__(self) -> None:
        _freeze(self, "percentiles")

    def exceedance(self, threshold: float) -> float:
        """Return the fraction of years whose loss exceeds ``threshold``.

        Parameters
        ----------
        threshold : float
            A loss.

        Returns
        -------
        float
        """
        return sum(1 for x in self.annual_losses if x > threshold) / len(self.annual_losses)


@dataclass(frozen=True)
class TargetPayoffs:
    """Payoffs of one target in a security game.

    Attributes
    ----------
    name : str
        Label of the target.
    defender_covered, defender_uncovered : float
        Defender's payoff if the target is attacked while covered or uncovered;
        covered must be greater.
    attacker_covered, attacker_uncovered : float
        Attacker's payoff in the same two cases; uncovered must be greater.
    """

    name: str
    defender_covered: float
    defender_uncovered: float
    attacker_covered: float
    attacker_uncovered: float

    def __post_init__(self) -> None:
        if not self.defender_covered > self.defender_uncovered:
            raise ValueError(f"{self.name}: the defender must prefer a covered target")
        if not self.attacker_uncovered > self.attacker_covered:
            raise ValueError(f"{self.name}: the attacker must prefer an uncovered target")


@dataclass(frozen=True)
class StackelbergResult:
    """A strong Stackelberg equilibrium of a security game.

    Attributes
    ----------
    coverage : mapping of str to float
        Probability that each target is protected.
    attacked : str
        The attacker's best response, ties broken in the defender's favour.
    defender_utility, attacker_utility : float
        Expected payoffs at the equilibrium.
    uniform_defender_utility : float
        Defender's payoff if the resources were spread evenly instead.
    """

    coverage: Mapping[str, float]
    attacked: str
    defender_utility: float
    attacker_utility: float
    uniform_defender_utility: float

    def __post_init__(self) -> None:
        _freeze(self, "coverage")


@dataclass(frozen=True)
class AdviceValue:
    """Herley's comparison of the user effort security advice costs with the losses it avoids.

    Attributes
    ----------
    user_cost : float
        Yearly value of the time all users spend following the advice.
    loss_avoided : float
        Yearly losses the advice prevents.
    ratio : float
        ``user_cost / loss_avoided``.
    break_even_minutes : float
        Daily minutes per user at which the advice would pay for itself.
    worthwhile : bool
        True if the losses avoided exceed the user cost.
    """

    user_cost: float
    loss_avoided: float
    ratio: float
    break_even_minutes: float
    worthwhile: bool


@dataclass(frozen=True)
class KillChainResult:
    """Simulated intrusion attempts against layered detection.

    Attributes
    ----------
    stopped : mapping of str to int
        Attempts stopped at each kill-chain phase.
    successes : int
        Attempts that completed every phase.
    success_rate : float
        ``successes`` over the number of attempts.
    analytic_success : float
        The product of the miss probabilities.
    """

    stopped: Mapping[str, int]
    successes: int
    success_rate: float
    analytic_success: float

    def __post_init__(self) -> None:
        _freeze(self, "stopped")


@dataclass(frozen=True)
class BAGNode:
    """A non-root node of a Bayesian attack graph.

    Attributes
    ----------
    name : str
        The attacker state, such as ``"root on db"``.
    kind : str
        ``"and"`` (every parent must hold) or ``"or"`` (any parent suffices).
    parents : mapping of str to float
        Each parent and the probability that the exploit from it succeeds.
    """

    name: str
    kind: str
    parents: Mapping[str, float]

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("node name must be a non-empty string")
        if self.kind not in GATE_KINDS:
            raise ValueError(f"node kind must be one of {GATE_KINDS}")
        _freeze(self, "parents")
        if not self.parents:
            raise ValueError(f"node {self.name!r} needs at least one parent")


@dataclass(frozen=True)
class BAGResult:
    """Marginal probabilities in a Bayesian attack graph.

    Attributes
    ----------
    unconditional : mapping of str to float
        Probability of each node with no evidence.
    posterior : mapping of str to float
        Probability of each node given the evidence.
    evidence : mapping of str to bool
        The observed nodes.
    """

    unconditional: Mapping[str, float]
    posterior: Mapping[str, float]
    evidence: Mapping[str, bool]

    def __post_init__(self) -> None:
        _freeze(self, "unconditional", "posterior", "evidence")


@dataclass(frozen=True)
class BreachFit:
    """Lognormal and power-law fits to breach sizes, compared by likelihood ratio.

    Attributes
    ----------
    xmin : float
        Lower cut-off; only sizes at or above it are fitted.
    lognormal_mu, lognormal_sigma : float
        Maximum-likelihood lognormal parameters.
    power_law_alpha : float
        Maximum-likelihood power-law exponent.
    log_likelihood_ratio : float
        Lognormal minus power-law log-likelihood; positive favours the lognormal.
    p_value : float
        Vuong's two-sided significance of the sign of the ratio.
    preferred : str
        ``"lognormal"`` or ``"power law"``.
    """

    xmin: float
    lognormal_mu: float
    lognormal_sigma: float
    power_law_alpha: float
    log_likelihood_ratio: float
    p_value: float
    preferred: str


@dataclass(frozen=True)
class SyntheticVulnerability:
    """A made-up vulnerability with the features EPSS-style models use.

    Attributes
    ----------
    cvss : float
        Base score, 0 to 10.
    exploit_code : bool
        Whether exploit code is public.
    remote : bool
        Whether it is network-reachable.
    exploited : bool
        Whether it was exploited in the simulated wild.
    """

    cvss: float
    exploit_code: bool
    remote: bool
    exploited: bool


@dataclass(frozen=True)
class EPSSResult:
    """A logistic exploit-prediction model and its prioritization against CVSS.

    Attributes
    ----------
    weights : mapping of str to float
        Fitted coefficient of each feature.
    intercept : float
        Fitted intercept.
    scores : tuple of float
        Predicted exploitation probability of each vulnerability.
    coverage, efficiency : float
        Recall and precision of flagging scores at or above the threshold.
    cvss_coverage, cvss_efficiency : float
        The same for flagging CVSS at or above 7.
    """

    weights: Mapping[str, float]
    intercept: float
    scores: tuple[float, ...]
    coverage: float
    efficiency: float
    cvss_coverage: float
    cvss_efficiency: float

    def __post_init__(self) -> None:
        _freeze(self, "weights")
