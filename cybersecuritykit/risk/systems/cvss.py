"""The Common Vulnerability Scoring System (NIAC 2004, FIRST 2005; v3.1 2019).

M. Schiffman et al., *Common Vulnerability Scoring System*, National
Infrastructure Advisory Council, 2004, handed to FIRST in 2005; FIRST,
*Common Vulnerability Scoring System v3.1: Specification Document*, 2019. A
vulnerability's base score combines how it is exploited (attack vector and
complexity, privileges, user interaction) with what it breaks (confidentiality,
integrity, availability) and whether the impact crosses a security scope. This
module implements the v3.1 base equations exactly; temporal and environmental
metrics, and v4.0, are left out.
"""

from __future__ import annotations

import math
from types import MappingProxyType

from cybersecuritykit.risk.core.base import CVSSResult

__all__ = ["CVSS_WEIGHTS", "cvss_base_score", "cvss_roundup"]

CVSS_WEIGHTS = MappingProxyType(
    {
        "AV": MappingProxyType({"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}),
        "AC": MappingProxyType({"L": 0.77, "H": 0.44}),
        "PR": MappingProxyType({"N": 0.85, "L": 0.62, "H": 0.27}),
        "UI": MappingProxyType({"N": 0.85, "R": 0.62}),
        "S": MappingProxyType({"U": 0.0, "C": 0.0}),
        "C": MappingProxyType({"H": 0.56, "L": 0.22, "N": 0.0}),
        "I": MappingProxyType({"H": 0.56, "L": 0.22, "N": 0.0}),
        "A": MappingProxyType({"H": 0.56, "L": 0.22, "N": 0.0}),
    }
)
"""Mapping: CVSS v3.1 base metric weights (PR changes to L 0.68 and H 0.5 when scope changes)."""

_SCOPE_CHANGED_PR = {"N": 0.85, "L": 0.68, "H": 0.5}


def cvss_roundup(value: float) -> float:
    """Round up to one decimal the way the CVSS v3.1 specification (Appendix A) defines it.

    Working in integers avoids floating-point artefacts such as 4.000000000001
    rounding up to 4.1.

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> risk.cvss_roundup(4.02)
    4.1
    """
    whole = round(value * 100_000)
    if whole % 10_000 == 0:
        return whole / 100_000
    return (math.floor(whole / 10_000) + 1) / 10.0


def _severity(score: float) -> str:
    if score == 0:
        return "None"
    if score < 4:
        return "Low"
    if score < 7:
        return "Medium"
    if score < 9:
        return "High"
    return "Critical"


def cvss_base_score(vector: str) -> CVSSResult:
    """Score a CVSS v3.1 base vector such as ``"CVSS:3.1/AV:N/AC:L/..."``.

    Parameters
    ----------
    vector : str
        A vector with the ``CVSS:3.1`` (or ``CVSS:3.0``) prefix and each of the
        eight base metrics exactly once, in any order.

    Returns
    -------
    CVSSResult
        Sub-scores, base score and qualitative severity.

    Raises
    ------
    ValueError
        The vector is malformed, repeats or misses a metric, or has an unknown value.

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> risk.cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").base_score
    9.8
    """
    if not isinstance(vector, str):
        raise TypeError("vector must be a string")
    prefix, _, body = vector.partition("/")
    if prefix not in ("CVSS:3.0", "CVSS:3.1") or not body:
        raise ValueError("vector must start with CVSS:3.1/")
    metrics: dict[str, str] = {}
    for part in body.split("/"):
        key, sep, value = part.partition(":")
        if not sep or key not in CVSS_WEIGHTS or key in metrics:
            raise ValueError(f"bad or repeated metric {part!r}")
        if value not in CVSS_WEIGHTS[key]:
            raise ValueError(f"unknown value {value!r} for metric {key}")
        metrics[key] = value
    if len(metrics) != len(CVSS_WEIGHTS):
        raise ValueError(f"missing metrics: {sorted(set(CVSS_WEIGHTS) - set(metrics))}")
    changed = metrics["S"] == "C"
    w = {k: CVSS_WEIGHTS[k][v] for k, v in metrics.items()}
    if changed:
        w["PR"] = _SCOPE_CHANGED_PR[metrics["PR"]]
    iss = 1 - (1 - w["C"]) * (1 - w["I"]) * (1 - w["A"])
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * w["AV"] * w["AC"] * w["PR"] * w["UI"]
    if impact <= 0:
        score = 0.0
    elif changed:
        score = cvss_roundup(min(1.08 * (impact + exploitability), 10))
    else:
        score = cvss_roundup(min(impact + exploitability, 10))
    return CVSSResult(vector, metrics, impact, exploitability, score, _severity(score))
