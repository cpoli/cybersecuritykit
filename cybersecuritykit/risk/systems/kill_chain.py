"""The intrusion kill chain (Hutchins, Cloppert and Amin, 2011).

E. M. Hutchins, M. J. Cloppert and R. M. Amin, "Intelligence-driven computer
network defense informed by analysis of adversary campaigns and intrusion kill
chains", *6th International Conference on Information Warfare and Security*
(ICIW), 2011. An intrusion must complete seven phases in order; the defender
wins by breaking any one of them, so independent detections at several phases
multiply the attacker's chance of failing. Here attempts are simulated with a
seeded detection probability per phase; the paper's courses-of-action matrix
and campaign analysis are out of scope.
"""

from __future__ import annotations

import math
import random
from collections.abc import Mapping

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.risk.core.base import KillChainResult

__all__ = ["KILL_CHAIN_PHASES", "kill_chain"]

KILL_CHAIN_PHASES = (
    "reconnaissance",
    "weaponization",
    "delivery",
    "exploitation",
    "installation",
    "command and control",
    "actions on objectives",
)
"""tuple of str: The seven phases of an intrusion, in order."""


def kill_chain(
    detection: Mapping[str, float], attempts: int = 1_000, seed: int = DEFAULT_SEED
) -> KillChainResult:
    """Simulate intrusion attempts through the kill chain.

    Parameters
    ----------
    detection : mapping of str to float
        Probability of detecting and stopping an attempt at each phase; phases
        left out have no detection.
    attempts : int, optional
        Number of simulated attempts (at least 1).
    seed : int, optional
        Seed of the simulation.

    Returns
    -------
    KillChainResult
        Attempts stopped per phase, successes and the analytic success rate.

    Raises
    ------
    ValueError
        ``detection`` names an unknown phase.

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> risk.kill_chain({"delivery": 1.0}, attempts=10).stopped["delivery"]
    10
    """
    unknown = set(detection) - set(KILL_CHAIN_PHASES)
    if unknown:
        raise ValueError(f"unknown kill-chain phases: {sorted(unknown)}")
    for phase, p in detection.items():
        _validation.probability(p, f"detection at {phase}")
    _validation.integer(attempts, "attempts", 1)
    _validation.seed(seed)
    rng = random.Random(seed)
    rates = [detection.get(phase, 0.0) for phase in KILL_CHAIN_PHASES]
    stopped = dict.fromkeys(KILL_CHAIN_PHASES, 0)
    successes = 0
    for _ in range(attempts):
        for phase, rate in zip(KILL_CHAIN_PHASES, rates, strict=True):
            if rng.random() < rate:
                stopped[phase] += 1
                break
        else:
            successes += 1
    analytic = math.prod(1 - r for r in rates)
    return KillChainResult(stopped, successes, successes / attempts, analytic)
