"""bcrypt-style adaptive cost and Argon2-style memory hardness."""

import hashlib

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

auth = csk.auth


def test_eks_hash_matches_its_published_schedule():
    salt = b"\x01" * 16
    state = hashlib.sha256(salt + b"kabo").digest()
    for _ in range(2**3):
        state = hashlib.sha256(state + b"kabo").digest()
        state = hashlib.sha256(state + salt).digest()
    expected = hashlib.sha256(state + b"OrpheanBeholderScryDoubt").digest()
    result = auth.eks_hash("kabo", salt, cost=3)
    assert result.digest == expected and result.cost == 3


@settings(max_examples=25, deadline=None)
@given(st.integers(0, 10))
def test_each_cost_step_doubles_the_work(cost):
    low = auth.eks_hash("kabo", b"salt", cost)
    high = auth.eks_hash("kabo", b"salt", cost + 1)
    assert high.work - 2 == 2 * (low.work - 2)
    assert low.digest != high.digest


def test_adaptive_cost_tracks_moores_law():
    assert auth.adaptive_cost(1999) == 6
    assert auth.adaptive_cost(2009) == 11
    assert auth.adaptive_cost(2010, doubling_years=1.0) == 17


def test_slow_hash_rejects_bad_arguments():
    with pytest.raises(ValueError):
        auth.eks_hash("kabo", b"salt", -1)
    with pytest.raises(ValueError):
        auth.eks_hash("kabo", b"salt", 25)
    with pytest.raises(ValueError):
        auth.eks_hash("kabo", b"", 1)
    with pytest.raises(TypeError):
        auth.eks_hash(b"kabo", b"salt", 1)
    with pytest.raises(ValueError):
        auth.adaptive_cost(1990)
    with pytest.raises(ValueError):
        auth.adaptive_cost(2000, doubling_years=0)


def test_memory_hard_hash_references_only_earlier_blocks():
    result = auth.memory_hard_hash("kabo", b"salt", 64)
    assert result.references[:2] == (-1, -1)
    assert all(0 <= r < j - 1 for j, r in enumerate(result.references) if j >= 2)
    assert result.digest == auth.memory_hard_hash("kabo", b"salt", 64).digest
    assert result.digest != auth.memory_hard_hash("kabo", b"tlas", 64).digest
    assert result.digest != auth.memory_hard_hash("kabp", b"salt", 64).digest


def test_storing_every_block_costs_one_hash_per_block():
    result = auth.memory_hard_hash("kabo", b"salt", 128)
    full = auth.tradeoff_attack(result, stored_every=1)
    assert full.hashes == 128 and full.stored_blocks == 128 and full.penalty == 1.0


def test_storing_less_memory_costs_more_hashes():
    result = auth.memory_hard_hash("kabo", b"salt", 256)
    costs = [auth.tradeoff_attack(result, stored_every=k) for k in (1, 2, 4, 8, 16)]
    assert [c.stored_blocks for c in costs] == [256, 128, 64, 32, 16]
    assert all(a.hashes < b.hashes for a, b in zip(costs[:-1], costs[1:], strict=True))
    assert abs(costs[1].memory_fraction - 0.5) < 1e-10


def test_memory_hard_rejects_bad_arguments():
    with pytest.raises(ValueError):
        auth.memory_hard_hash("kabo", b"salt", 2)
    with pytest.raises(TypeError):
        auth.memory_hard_hash(b"kabo", b"salt", 8)
    with pytest.raises(ValueError):
        auth.tradeoff_attack(auth.memory_hard_hash("kabo", b"salt", 8), stored_every=0)
