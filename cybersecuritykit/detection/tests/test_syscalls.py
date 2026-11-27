"""Tests for cybersecuritykit.detection.systems.syscalls."""

import pytest

import cybersecuritykit as csk

detection = csk.detection

FORREST = ("open", "read", "mmap", "mmap", "open", "getrlimit", "mmap", "close")
FORREST_ODD = ("open", "read", "mmap", "open", "open", "getrlimit", "mmap", "close")


def test_forrest_worked_example():
    # Forrest et al. (1996), section 3: lookahead k = 3 (window n = 4).
    model = detection.ngram_model([detection.SyscallTrace(FORREST)], n=4)
    assert len(model) == 17
    assert ("open", 1, "read") in model.entries
    assert ("mmap", 3, "close") not in model.entries
    score = detection.ngram_score(model, detection.SyscallTrace(FORREST_ODD))
    assert score.mismatches == 4
    assert score.checked == 3 + 3 + 3 + 3 + 3 + 2 + 1
    assert 0 < score.rate < 1
    assert score.anomalous_windows <= len(FORREST_ODD)


def test_sequence_database_holds_each_window():
    model = detection.ngram_model([detection.SyscallTrace(FORREST)], n=4, method="sequences")
    assert len(model) == len(FORREST) - 4 + 1
    same = detection.ngram_score(model, detection.SyscallTrace(FORREST))
    assert (same.mismatches, same.checked, same.rate) == (0, 5, 0.0)
    odd = detection.ngram_score(model, detection.SyscallTrace(FORREST_ODD))
    assert odd.mismatches == odd.anomalous_windows > 0
    short = detection.ngram_model(
        [detection.SyscallTrace(("open", "close"))], n=4, method="sequences"
    )
    assert short.entries == frozenset({("open", "close")})


def test_syscall_traces_are_seeded_and_the_exploit_is_detected():
    trace = detection.syscall_trace(2, seed=1)
    assert trace == detection.syscall_trace(2, seed=1)
    assert trace.calls[:3] == ("execve", "brk", "open")
    assert trace.calls[-2:] == ("close", "exit")
    assert trace.label == "normal"
    exploited = detection.syscall_trace(8, exploited=True, seed=4)
    assert exploited.label == "exploited" and "setuid" in exploited.calls
    model = detection.ngram_model([detection.syscall_trace(8, seed=s) for s in range(20)])
    assert detection.ngram_score(model, detection.syscall_trace(8, seed=99)).mismatches == 0
    assert detection.ngram_score(model, exploited).mismatches > 0


def test_empty_score_rate_is_zero():
    assert detection.NgramScore(0, 0, 0).rate == 0.0


def test_syscalls_reject_bad_input():
    with pytest.raises(ValueError):
        detection.syscall_trace(0)
    with pytest.raises(TypeError):
        detection.syscall_trace(2, exploited=1)
    with pytest.raises(ValueError, match="empty"):
        detection.ngram_model([])
    with pytest.raises(TypeError):
        detection.ngram_model([("open",)])
    with pytest.raises(ValueError):
        detection.ngram_model([detection.syscall_trace()], n=1)
    with pytest.raises(ValueError, match="method"):
        detection.ngram_model([detection.syscall_trace()], method="bags")
    model = detection.ngram_model([detection.syscall_trace()])
    with pytest.raises(TypeError, match="ngram_model"):
        detection.ngram_score(frozenset(), detection.syscall_trace())
    with pytest.raises(TypeError):
        detection.ngram_score(model, ("open",))
