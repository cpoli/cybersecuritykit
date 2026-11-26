"""Models and algorithms for :mod:`cybersecuritykit.symmetric`."""

from cybersecuritykit.symmetric.systems.aes import (
    AES_INV_SBOX,
    AES_SBOX,
    aes_cipher,
    aes_decrypt,
    aes_encrypt,
    aes_key_expansion,
    aes_master_key,
)
from cybersecuritykit.symmetric.systems.des import (
    DES_SBOXES,
    des_cipher,
    des_decrypt,
    des_encrypt,
    des_key_schedule,
)
from cybersecuritykit.symmetric.systems.differential import (
    difference_distribution_table,
    differential_attack,
)
from cybersecuritykit.symmetric.systems.feistel import (
    feistel_cipher,
    feistel_decrypt,
    feistel_encrypt,
    feistel_round_function,
    feistel_round_key,
    feistel_round_keys,
)
from cybersecuritykit.symmetric.systems.gcm import (
    gcm_decrypt,
    gcm_encrypt,
    gcm_forbidden_attack,
    gf128_multiply,
    ghash,
)
from cybersecuritykit.symmetric.systems.hellman import (
    hellman_attack,
    hellman_tables,
)
from cybersecuritykit.symmetric.systems.lfsr import (
    berlekamp_massey,
    lfsr_sequence,
)
from cybersecuritykit.symmetric.systems.linear import (
    linear_approximation_table,
    linear_attack,
)
from cybersecuritykit.symmetric.systems.luby_rackoff import luby_rackoff_distinguisher
from cybersecuritykit.symmetric.systems.mac import (
    cbc_mac,
    cbc_mac_forge,
)
from cybersecuritykit.symmetric.systems.mitm import (
    double_encrypt,
    meet_in_the_middle,
)
from cybersecuritykit.symmetric.systems.modes import (
    cbc_decrypt,
    cbc_encrypt,
    cfb_decrypt,
    cfb_encrypt,
    ctr_decrypt,
    ctr_encrypt,
    ecb_decrypt,
    ecb_encrypt,
    ofb_decrypt,
    ofb_encrypt,
    pkcs7_pad,
    pkcs7_unpad,
    repeated_blocks,
)
from cybersecuritykit.symmetric.systems.padding_oracle import (
    make_padding_oracle,
    padding_oracle_attack,
)
from cybersecuritykit.symmetric.systems.rc4 import (
    fms_attack,
    fms_weak_ivs,
    rc4_encrypt,
    rc4_keystream,
    wep_encrypt,
)
from cybersecuritykit.symmetric.systems.slide import slide_attack
from cybersecuritykit.symmetric.systems.spn import (
    HEYS_SBOX,
    avalanche,
    spn_cipher,
    spn_decrypt,
    spn_encrypt,
    spn_key_schedule,
    spn_permute,
    spn_round_keys,
    spn_substitute,
)
from cybersecuritykit.symmetric.systems.square import (
    integral_sums,
    square_attack,
)
from cybersecuritykit.symmetric.systems.sweet32 import sweet32_attack

__all__: list[str] = [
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
    "difference_distribution_table",
    "differential_attack",
    "feistel_cipher",
    "feistel_decrypt",
    "feistel_encrypt",
    "feistel_round_function",
    "feistel_round_key",
    "feistel_round_keys",
    "gcm_decrypt",
    "gcm_encrypt",
    "gcm_forbidden_attack",
    "gf128_multiply",
    "ghash",
    "hellman_attack",
    "hellman_tables",
    "berlekamp_massey",
    "lfsr_sequence",
    "linear_approximation_table",
    "linear_attack",
    "luby_rackoff_distinguisher",
    "cbc_mac",
    "cbc_mac_forge",
    "double_encrypt",
    "meet_in_the_middle",
    "cbc_decrypt",
    "cbc_encrypt",
    "cfb_decrypt",
    "cfb_encrypt",
    "ctr_decrypt",
    "ctr_encrypt",
    "ecb_decrypt",
    "ecb_encrypt",
    "ofb_decrypt",
    "ofb_encrypt",
    "pkcs7_pad",
    "pkcs7_unpad",
    "repeated_blocks",
    "make_padding_oracle",
    "padding_oracle_attack",
    "fms_attack",
    "fms_weak_ivs",
    "rc4_encrypt",
    "rc4_keystream",
    "wep_encrypt",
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
    "integral_sums",
    "square_attack",
    "sweet32_attack",
]
