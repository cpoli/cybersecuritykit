"""Password files: Morris-Thompson salting and offline guessing."""

import hashlib

import pytest

import cybersecuritykit as csk

auth = csk.auth

PASSWORDS = {"alice": "kabo", "bob": "kabo", "carol": "tusemi7", "dave": "zz9!Qx"}


def test_unsalted_records_store_the_plain_sha256_digest():
    file = auth.password_file(PASSWORDS)
    record = file.records[0]
    assert record.user == "alice" and record.salt == b""
    assert record.digest == hashlib.sha256(b"kabo").digest()
    # Equal passwords give equal records: the leak salt was invented to stop.
    assert file.records[0].digest == file.records[1].digest


def test_rounds_iterate_the_hash():
    record = auth.password_file({"alice": "kabo"}, rounds=2).records[0]
    assert record.digest == hashlib.sha256(hashlib.sha256(b"kabo").digest()).digest()


def test_salted_records_hide_shared_passwords():
    file = auth.password_file(PASSWORDS, salt_bits=12, seed=5)
    assert file.distinct_salts == 4
    assert all(len(r.salt) == 2 and int.from_bytes(r.salt, "big") < 4096 for r in file.records)
    assert file.records[0].digest != file.records[1].digest


def test_verify_password_checks_the_salted_iterated_hash():
    file = auth.password_file(PASSWORDS, salt_bits=12, rounds=25, seed=5)
    assert auth.verify_password(file, "carol", "tusemi7")
    assert not auth.verify_password(file, "carol", "tusemi8")
    assert not auth.verify_password(file, "mallory", "kabo")


def test_one_precomputed_table_cracks_every_unsalted_record():
    words = ["kabo", "tusemi7", "other"]
    result = auth.precomputed_attack(auth.password_file(PASSWORDS), words)
    assert dict(result.cracked) == {"alice": "kabo", "bob": "kabo", "carol": "tusemi7"}
    assert result.hashes == 3 and result.total == 4
    assert result.fraction == 0.75
    salted = auth.precomputed_attack(auth.password_file(PASSWORDS, salt_bits=12, seed=5), words)
    assert salted.cracked == {}


def test_salt_multiplies_the_cost_of_a_guessing_attack():
    guesses = ["other", "kabo", "tusemi7"]
    plain = auth.guessing_attack(auth.password_file(PASSWORDS), guesses)
    salted = auth.guessing_attack(auth.password_file(PASSWORDS, salt_bits=12, seed=5), guesses)
    assert dict(plain.cracked) == dict(salted.cracked)
    assert dict(plain.guess_numbers) == {"alice": 2, "bob": 2, "carol": 3}
    assert plain.hashes == 3
    # Four salts: four hashes per guess, one fewer once a user is cracked.
    assert salted.hashes == 4 + 4 + 2


def test_guessing_stops_at_the_budget_and_counts_rounds():
    file = auth.password_file(PASSWORDS, rounds=25)
    result = auth.guessing_attack(file, ["other", "kabo"], max_guesses=1)
    assert result.guesses == 1 and result.cracked == {}
    assert result.hashes == 25


def test_guessing_stops_early_when_everyone_is_cracked():
    result = auth.guessing_attack(auth.password_file({"a": "x"}), iter(["x", "y", "z"]))
    assert result.guesses == 1


def test_an_empty_file_has_nothing_to_crack():
    result = auth.guessing_attack(auth.password_file({}), ["x"])
    assert result.fraction == 0.0 and result.guesses == 0


@pytest.mark.parametrize(
    "kwargs, error",
    [
        ({"salt_bits": -1}, ValueError),
        ({"salt_bits": 129}, ValueError),
        ({"rounds": 0}, ValueError),
        ({"passwords": {"a": b"x"}}, TypeError),
        ({"passwords": {1: "x"}}, TypeError),
    ],
)
def test_password_file_rejects_bad_arguments(kwargs, error):
    with pytest.raises(error):
        auth.password_file(**{"passwords": PASSWORDS, **kwargs})


def test_attacks_reject_bad_budgets():
    file = auth.password_file(PASSWORDS)
    with pytest.raises(ValueError):
        auth.guessing_attack(file, ["x"], max_guesses=0)
    with pytest.raises(TypeError):
        auth.guessing_attack(file, [b"x"])
