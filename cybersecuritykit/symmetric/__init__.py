"""Symmetric cryptography: block ciphers, modes of operation, and their attacks."""

from cybersecuritykit.symmetric.core.base import (
    AvalancheResult,
    BlockCipher,
    LinearComplexityResult,
    LubyRackoffResult,
    SlideAttackResult,
)
from cybersecuritykit.symmetric.systems.aes import (
    aes_cipher,
    aes_decrypt,
    aes_encrypt,
    AES_INV_SBOX,
    aes_key_expansion,
    aes_master_key,
    AES_SBOX,
)
from cybersecuritykit.symmetric.systems.des import (
    des_cipher,
    des_decrypt,
    des_encrypt,
    des_key_schedule,
    DES_SBOXES,
)
from cybersecuritykit.symmetric.systems.feistel import (
    feistel_cipher,
    feistel_decrypt,
    feistel_encrypt,
    feistel_round_function,
    feistel_round_key,
    feistel_round_keys,
)
from cybersecuritykit.symmetric.systems.lfsr import (
    berlekamp_massey,
    lfsr_sequence,
)
from cybersecuritykit.symmetric.systems.luby_rackoff import luby_rackoff_distinguisher
from cybersecuritykit.symmetric.systems.slide import slide_attack
from cybersecuritykit.symmetric.systems.spn import (
    avalanche,
    HEYS_SBOX,
    spn_cipher,
    spn_decrypt,
    spn_encrypt,
    spn_key_schedule,
    spn_permute,
    spn_round_keys,
    spn_substitute,
)

__all__: list[str] = [
    "AvalancheResult",
    "BlockCipher",
    "LinearComplexityResult",
    "LubyRackoffResult",
    "SlideAttackResult",
    "AES_INV_SBOX",
    "AES_SBOX",
    "aes_cipher",
    "aes_decrypt",
    "aes_encrypt",
    "aes_key_expansion",
    "aes_master_key",
    "DES_SBOXES",
    "des_cipher",
    "des_decrypt",
    "des_encrypt",
    "des_key_schedule",
    "feistel_cipher",
    "feistel_decrypt",
    "feistel_encrypt",
    "feistel_round_function",
    "feistel_round_key",
    "feistel_round_keys",
    "berlekamp_massey",
    "lfsr_sequence",
    "luby_rackoff_distinguisher",
    "slide_attack",
    "HEYS_SBOX",
    "avalanche",
    "spn_cipher",
    "spn_decrypt",
    "spn_encrypt",
    "spn_key_schedule",
    "spn_permute",
    "spn_round_keys",
    "spn_substitute",
]
