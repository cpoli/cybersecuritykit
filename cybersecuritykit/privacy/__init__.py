"""Data privacy: anonymization, re-identification, and differential privacy."""

from cybersecuritykit.privacy.core.base import (
    AnonymizedTable,
    CensusReconstruction,
    CensusStat,
    CensusTables,
    DisclosureResult,
    EquivalenceClass,
    GeneralizedRecord,
    LinkageResult,
    Person,
    QueryRelease,
    RandomizedResponseResult,
    ReconstructionResult,
    Resident,
    TrackerAttack,
    Uniqueness,
)
from cybersecuritykit.privacy.systems.anonymity import (
    entropy_l_diversity,
    equivalence_classes,
    generalize,
    homogeneity_attack,
    k_anonymity,
    k_anonymize,
    l_diversity,
    MAX_LEVELS,
    t_closeness,
)
from cybersecuritykit.privacy.systems.census import (
    CENSUS_GROUPS,
    census_reconstruct,
    census_tables,
)
from cybersecuritykit.privacy.systems.linkage import (
    linkage_attack,
    QUASI_IDENTIFIERS,
    uniqueness,
)
from cybersecuritykit.privacy.systems.population import (
    CONDITIONS,
    REFERENCE_YEAR,
    synthetic_population,
    ZIP_CODES,
)
from cybersecuritykit.privacy.systems.randomized_response import (
    randomized_response,
    warner_variance,
)
from cybersecuritykit.privacy.systems.reconstruction import (
    noisy_subset_sums,
    reconstruction_attack,
)
from cybersecuritykit.privacy.systems.tracker import (
    restricted_query,
    tracker_attack,
)

__all__: list[str] = [
    "AnonymizedTable",
    "CensusReconstruction",
    "CensusStat",
    "CensusTables",
    "DisclosureResult",
    "EquivalenceClass",
    "GeneralizedRecord",
    "LinkageResult",
    "Person",
    "QueryRelease",
    "RandomizedResponseResult",
    "ReconstructionResult",
    "Resident",
    "TrackerAttack",
    "Uniqueness",
    "MAX_LEVELS",
    "entropy_l_diversity",
    "equivalence_classes",
    "generalize",
    "homogeneity_attack",
    "k_anonymity",
    "k_anonymize",
    "l_diversity",
    "t_closeness",
    "CENSUS_GROUPS",
    "census_reconstruct",
    "census_tables",
    "QUASI_IDENTIFIERS",
    "linkage_attack",
    "uniqueness",
    "CONDITIONS",
    "REFERENCE_YEAR",
    "ZIP_CODES",
    "synthetic_population",
    "randomized_response",
    "warner_variance",
    "noisy_subset_sums",
    "reconstruction_attack",
    "restricted_query",
    "tracker_attack",
]
