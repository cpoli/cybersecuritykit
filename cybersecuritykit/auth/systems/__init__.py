"""Models and algorithms for :mod:`cybersecuritykit.auth`."""

from cybersecuritykit.auth.systems.chap import (
    chap_challenge,
    chap_dictionary_attack,
    chap_exchange,
    chap_response,
    chap_verify,
)
from cybersecuritykit.auth.systems.corpus import (
    POLICIES,
    complies,
    synthetic_corpus,
    synthetic_vocabulary,
)
from cybersecuritykit.auth.systems.dictionary import (
    RULES,
    dictionary_attack,
    mangle,
)
from cybersecuritykit.auth.systems.lamport import (
    lamport_chain,
    lamport_server,
    lamport_verify,
)
from cybersecuritykit.auth.systems.memoryhard import (
    memory_hard_hash,
    tradeoff_attack,
)
from cybersecuritykit.auth.systems.metrics import (
    guessing_metrics,
    guesswork_bits,
    min_entropy,
    shannon_entropy,
    success_rate_bits,
)
from cybersecuritykit.auth.systems.otp import (
    OTP_ALGORITHMS,
    hotp,
    hotp_guess_probability,
    hotp_verify,
    totp,
    totp_drift,
    totp_verify,
)
from cybersecuritykit.auth.systems.pcfg import (
    pcfg_guesses,
    segment,
    train_pcfg,
)
from cybersecuritykit.auth.systems.rainbow import (
    rainbow_coverage,
    rainbow_lookup,
    rainbow_table,
)
from cybersecuritykit.auth.systems.slowhash import (
    adaptive_cost,
    eks_hash,
)
from cybersecuritykit.auth.systems.storage import (
    guessing_attack,
    hash_password,
    password_file,
    precomputed_attack,
    verify_password,
)
from cybersecuritykit.auth.systems.zipf import zipf_fit

__all__: list[str] = [
    "OTP_ALGORITHMS",
    "POLICIES",
    "RULES",
    "adaptive_cost",
    "chap_challenge",
    "chap_dictionary_attack",
    "chap_exchange",
    "chap_response",
    "chap_verify",
    "complies",
    "dictionary_attack",
    "eks_hash",
    "guessing_attack",
    "guessing_metrics",
    "guesswork_bits",
    "hash_password",
    "hotp",
    "hotp_guess_probability",
    "hotp_verify",
    "lamport_chain",
    "lamport_server",
    "lamport_verify",
    "mangle",
    "memory_hard_hash",
    "min_entropy",
    "password_file",
    "pcfg_guesses",
    "precomputed_attack",
    "rainbow_coverage",
    "rainbow_lookup",
    "rainbow_table",
    "segment",
    "shannon_entropy",
    "success_rate_bits",
    "synthetic_corpus",
    "synthetic_vocabulary",
    "totp",
    "totp_drift",
    "totp_verify",
    "tradeoff_attack",
    "train_pcfg",
    "verify_password",
    "zipf_fit",
]
