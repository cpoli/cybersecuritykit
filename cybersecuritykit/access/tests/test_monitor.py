"""Anderson's reference monitor and Saltzer-Schroeder least privilege, via cybersecuritykit.access."""

import pytest

import cybersecuritykit as csk

access = csk.access

POLICY = access.access_matrix(
    {("alice", "payroll"): {"read", "write"}, ("bob", "payroll"): {"read"}}
)


def test_complete_mediation_admits_exactly_what_the_matrix_allows():
    trace = [
        access.AccessRequest("alice", "payroll", "write"),
        access.AccessRequest("bob", "payroll", "write"),
        access.AccessRequest("bob", "payroll", "read"),
    ]
    result = access.reference_monitor(POLICY, trace)
    assert result.decisions == (True, False, True)
    assert result.audit == tuple(trace)
    assert result.bypassed == 0 and result.violations == 0


def test_an_unmediated_path_bypasses_the_monitor_and_its_audit():
    trace = [
        access.AccessRequest("bob", "payroll", "write", path="dma"),
        access.AccessRequest("bob", "payroll", "write"),
    ]
    result = access.reference_monitor(POLICY, trace)
    assert result.decisions == (True, False)
    assert result.audit == (trace[1],)
    assert result.bypassed == 1 and result.violations == 1
    # Mediating that path too closes the hole.
    closed = access.reference_monitor(POLICY, trace, mediated={"syscall", "dma"})
    assert closed.decisions == (False, False) and closed.violations == 0


def test_the_monitor_rejects_malformed_requests():
    with pytest.raises(TypeError, match="AccessRequest"):
        access.reference_monitor(POLICY, [("bob", "payroll", "read")])  # type: ignore[list-item]
    with pytest.raises(ValueError, match="path"):
        access.reference_monitor(POLICY, [access.AccessRequest("bob", "payroll", "read", "")])


def test_least_privilege_audit_counts_unused_rights():
    granted = access.access_matrix(
        {
            ("backup", "home"): {"read", "write", "delete"},
            ("backup", "tape"): {"write"},
            ("web", "home"): {"read"},
        }
    )
    workload = [
        access.AccessRequest("backup", "home", "read"),
        access.AccessRequest("backup", "tape", "write"),
        access.AccessRequest("backup", "home", "read"),
        access.AccessRequest("web", "secrets", "read"),
    ]
    audit = access.least_privilege_audit(granted, workload)
    assert audit.granted == 5 and audit.used == 2
    assert dict(audit.excess.cells) == {
        ("backup", "home"): frozenset({"write", "delete"}),
        ("web", "home"): frozenset({"read"}),
    }
    assert audit.denied == (workload[3],)


def test_the_least_privilege_matrix_grants_exactly_the_workload():
    workload = [
        access.AccessRequest("backup", "home", "read"),
        access.AccessRequest("backup", "tape", "write"),
    ]
    minimal = access.least_privilege_matrix(workload)
    audit = access.least_privilege_audit(minimal, workload)
    assert audit.granted == audit.used == 2
    assert not audit.excess.cells and not audit.denied
