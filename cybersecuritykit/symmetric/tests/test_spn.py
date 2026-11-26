"""Shannon's SP network and diffusion, through the public API of cybersecuritykit.symmetric."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

import cybersecuritykit as csk

sym = csk.symmetric


def test_heys_sbox_is_the_published_table():
    # Heys (2002), Table 1: the first row of DES's S1.
    assert sym.HEYS_SBOX == (14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7)
    assert sorted(sym.HEYS_SBOX) == list(range(16))


def test_zero_key_round_worked_by_hand():
    # S(0) = E in every nibble gives 0xEEEE; the transposition sends the
    # three set bits of each nibble to the first three nibbles: 0xFFF0.
    # One full round then a final key-mixed S layer: S(F)=7, S(0)=E.
    assert sym.spn_encrypt(0x0000, (0, 0, 0)) == 0x777E


def test_spn_decrypt_inverts_encrypt_with_the_reference_keys():
    keys = sym.spn_round_keys(4, seed=1)
    assert len(keys) == 5
    for block in (0, 1, 0x1234, 0xFFFF):
        assert sym.spn_decrypt(sym.spn_encrypt(block, keys), keys) == block


@given(st.integers(0, 0xFFFF), st.lists(st.integers(0, 0xFFFF), min_size=2, max_size=6))
def test_spn_is_a_permutation_for_any_round_keys(block, keys):
    assert sym.spn_decrypt(sym.spn_encrypt(block, keys), keys) == block


def test_spn_key_schedule_rotates_a_16_bit_master_key():
    assert sym.spn_key_schedule(0x1234, rounds=2) == (0x1234, 0x2341, 0x3412)
    cipher = sym.spn_cipher(0xBEEF)
    assert cipher.block_size == 2
    block = (0x1234).to_bytes(2, "big")
    assert cipher.decrypt(cipher.encrypt(block)) == block
    expected = sym.spn_encrypt(0x1234, sym.spn_key_schedule(0xBEEF))
    assert cipher.encrypt(block) == expected.to_bytes(2, "big")


def test_avalanche_grows_with_rounds_to_about_half_the_bits():
    def rounds(r):
        keys = sym.spn_round_keys(r, seed=3)
        return sym.avalanche(lambda x: sym.spn_encrypt(x, keys), 16, samples=200, seed=4)

    one, four = rounds(1), rounds(4)
    assert one.mean_flipped < 4
    assert 7 < four.mean_flipped < 9
    assert len(four.flip_probability) == 16 and len(four.flip_probability[0]) == 16
    assert four.samples == 200 and four.block_bits == 16
    assert all(0 <= p <= 1 for row in four.flip_probability for p in row)


def test_spn_rejects_bad_inputs():
    with pytest.raises(ValueError, match="block"):
        sym.spn_encrypt(1 << 16, (0, 0))
    with pytest.raises(ValueError, match="at least two"):
        sym.spn_encrypt(0, (0,))
    with pytest.raises(ValueError, match="round key"):
        sym.spn_decrypt(0, (0, 1 << 16))
    with pytest.raises(TypeError):
        sym.spn_encrypt(True, (0, 0))
    with pytest.raises(ValueError):
        sym.spn_round_keys(0)
    with pytest.raises(ValueError, match="key"):
        sym.spn_key_schedule(1 << 16)
    with pytest.raises(ValueError, match="2 bytes"):
        sym.spn_cipher(0).encrypt(b"abc")
    with pytest.raises(ValueError):
        sym.avalanche(lambda x: x, 0)
    with pytest.raises(ValueError):
        sym.avalanche(lambda x: x, 8, samples=0)


def test_spn_layers_match_the_worked_round_and_invert():
    assert sym.spn_substitute(0x0000) == 0xEEEE
    assert sym.spn_permute(0xEEEE) == 0xFFF0
    for block in (0, 0x1234, 0xBEEF, 0xFFFF):
        assert sym.spn_substitute(sym.spn_substitute(block), inverse=True) == block
        assert sym.spn_permute(sym.spn_permute(block)) == block
