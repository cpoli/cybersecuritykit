"""Detectors and models for :mod:`cybersecuritykit.detection`."""

from cybersecuritykit.detection.systems.audit import (
    AUDIT_METRICS,
    audit_log,
    denning_model,
)
from cybersecuritykit.detection.systems.baserate import (
    bayesian_detection_rate,
    required_false_alarm_rate,
)
from cybersecuritykit.detection.systems.bro import (
    BRO_EVENTS,
    bro,
)
from cybersecuritykit.detection.systems.correlation import (
    ALERT_FEATURES,
    alert_similarity,
    correlate_alerts,
)
from cybersecuritykit.detection.systems.cusum import (
    syn_fin_cusum,
)
from cybersecuritykit.detection.systems.evaluation import (
    FLOW_FEATURES,
    closed_world_detector,
    flow_feature,
    one_feature_rule,
)
from cybersecuritykit.detection.systems.flows import (
    ESTABLISHED_STATES,
    flows,
)
from cybersecuritykit.detection.systems.honeypot import (
    honeypot,
)
from cybersecuritykit.detection.systems.iforest import (
    average_path_length,
    isolation_forest,
    isolation_scores,
)
from cybersecuritykit.detection.systems.matching import (
    aho_corasick,
    aho_corasick_search,
    bad_character_table,
    boyer_moore,
    good_suffix_table,
    naive_search,
)
from cybersecuritykit.detection.systems.polygraph import (
    SIGNATURE_KINDS,
    extract_tokens,
    polygraph_signature,
    polymorphic_worm,
    signature_matches,
)
from cybersecuritykit.detection.systems.reassembly import (
    OVERLAP_POLICIES,
    overlap_evasion,
    reassemble,
)
from cybersecuritykit.detection.systems.roc import (
    binormal_roc,
    confusion,
    neyman_pearson_threshold,
    roc_curve,
)
from cybersecuritykit.detection.systems.snort import (
    RULE_PROTOCOLS,
    parse_rule,
    rule_matches,
    snort,
)
from cybersecuritykit.detection.systems.syscalls import (
    NGRAM_METHODS,
    ngram_model,
    ngram_score,
    syscall_trace,
)
from cybersecuritykit.detection.systems.trw import (
    threshold_random_walk,
    trw_expected_attempts,
)

__all__: list[str] = [
    "AUDIT_METRICS",
    "audit_log",
    "denning_model",
    "bayesian_detection_rate",
    "required_false_alarm_rate",
    "BRO_EVENTS",
    "bro",
    "ALERT_FEATURES",
    "alert_similarity",
    "correlate_alerts",
    "syn_fin_cusum",
    "FLOW_FEATURES",
    "closed_world_detector",
    "flow_feature",
    "one_feature_rule",
    "ESTABLISHED_STATES",
    "flows",
    "honeypot",
    "average_path_length",
    "isolation_forest",
    "isolation_scores",
    "aho_corasick",
    "aho_corasick_search",
    "bad_character_table",
    "boyer_moore",
    "good_suffix_table",
    "naive_search",
    "SIGNATURE_KINDS",
    "extract_tokens",
    "polygraph_signature",
    "polymorphic_worm",
    "signature_matches",
    "OVERLAP_POLICIES",
    "overlap_evasion",
    "reassemble",
    "binormal_roc",
    "confusion",
    "neyman_pearson_threshold",
    "roc_curve",
    "RULE_PROTOCOLS",
    "parse_rule",
    "rule_matches",
    "snort",
    "NGRAM_METHODS",
    "ngram_model",
    "ngram_score",
    "syscall_trace",
    "threshold_random_walk",
    "trw_expected_attempts",
]
