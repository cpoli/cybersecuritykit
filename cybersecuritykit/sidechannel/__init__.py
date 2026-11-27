"""Side channels: timing, power, cache, faults and emanations from simulated devices."""

from cybersecuritykit.sidechannel.core.base import (
    CacheTimingResult,
    DFAResult,
    EmanationResult,
    ExponentRecoveryResult,
    FactorRecoveryResult,
    FaultyEncryption,
    KeyByteResult,
    KeystrokeResult,
    Lucky13Result,
    PowerTraces,
    ProbingResult,
    Templates,
    TVLAResult,
)
from cybersecuritykit.sidechannel.systems.acoustic import (
    acoustic_attack,
    acoustic_decryption_device,
)
from cybersecuritykit.sidechannel.systems.cache import (
    bernstein_attack,
    cache_timing_device,
    timing_profile,
)
from cybersecuritykit.sidechannel.systems.emanation import (
    raster_emanation,
    van_eck_reconstruct,
)
from cybersecuritykit.sidechannel.systems.faults import (
    aes_fault_device,
    bdl_fault_attack,
    dfa_attack,
    faulty_crt_signer,
)
from cybersecuritykit.sidechannel.systems.keystroke import (
    KEY_PAIR_LATENCIES,
    keystroke_attack,
    keystroke_latencies,
)
from cybersecuritykit.sidechannel.systems.lucky13 import (
    lucky13_attack,
    lucky13_receiver,
    tls_cbc_seal,
)
from cybersecuritykit.sidechannel.systems.masking import (
    second_order_cpa,
)
from cybersecuritykit.sidechannel.systems.power import (
    LEAK_SAMPLES,
    MULTIPLY_LEVEL,
    SQUARE_LEVEL,
    aes_power_traces,
    cpa_attack,
    dpa_attack,
    modexp_power_trace,
    spa_attack,
)
from cybersecuritykit.sidechannel.systems.probing import (
    GADGETS,
    boolean_shares,
    isw_and,
    probing_check,
)
from cybersecuritykit.sidechannel.systems.remote import (
    brumley_boneh_attack,
    crt_timing_server,
)
from cybersecuritykit.sidechannel.systems.templates import (
    build_templates,
    template_attack,
)
from cybersecuritykit.sidechannel.systems.timing import (
    kocher_timing_attack,
    modexp_timing_device,
)
from cybersecuritykit.sidechannel.systems.tvla import (
    TVLA_THRESHOLD,
    tvla,
)

__all__: list[str] = [
    "CacheTimingResult",
    "DFAResult",
    "EmanationResult",
    "ExponentRecoveryResult",
    "FactorRecoveryResult",
    "FaultyEncryption",
    "GADGETS",
    "KEY_PAIR_LATENCIES",
    "KeyByteResult",
    "KeystrokeResult",
    "LEAK_SAMPLES",
    "Lucky13Result",
    "MULTIPLY_LEVEL",
    "PowerTraces",
    "ProbingResult",
    "SQUARE_LEVEL",
    "TVLAResult",
    "TVLA_THRESHOLD",
    "Templates",
    "acoustic_attack",
    "acoustic_decryption_device",
    "aes_fault_device",
    "aes_power_traces",
    "bdl_fault_attack",
    "bernstein_attack",
    "boolean_shares",
    "brumley_boneh_attack",
    "build_templates",
    "cache_timing_device",
    "cpa_attack",
    "crt_timing_server",
    "dfa_attack",
    "dpa_attack",
    "faulty_crt_signer",
    "isw_and",
    "keystroke_attack",
    "keystroke_latencies",
    "kocher_timing_attack",
    "lucky13_attack",
    "lucky13_receiver",
    "modexp_power_trace",
    "modexp_timing_device",
    "probing_check",
    "raster_emanation",
    "second_order_cpa",
    "spa_attack",
    "template_attack",
    "timing_profile",
    "tls_cbc_seal",
    "tvla",
    "van_eck_reconstruct",
]
