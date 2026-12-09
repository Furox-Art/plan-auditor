"""Regression tests for traffic exactness and strict-int boundaries."""

from __future__ import annotations

import pytest

from scripts.plan_graph import (
    PlanGraphError,
    _steps,
    effective_dependencies,
    required_outputs,
    step_index,
)
from scripts.traffic import audit_records
from supervisor.policies import _compile_policy, _parse_simple_toml_rules


def _request(session_id: object, seq: object) -> dict:
    return {
        "mode": "traffic_request",
        "host": "api.test",
        "class": "prompt",
        "session_id": session_id,
        "traffic_seq": seq,
        "ts": "2026-01-01T00:00:00+00:00",
    }


def _session(session_id: object, requests: object) -> dict:
    return {"mode": "traffic_session", "session_id": session_id, "requests": requests}


def test_audit_rejects_unattributed_requests_in_closed_session() -> None:
    records = [_request(None, 1), _session("s-1", 0)]
    summary = audit_records(records, allowed_hosts=["api.test"])
    assert summary["outcome"] == "INCOMPLETE"
    assert any(p["kind"] == "requests-without-session" for p in summary["session_problems"])


def test_audit_rejects_duplicate_session_records() -> None:
    records = [_session("s-1", 0), _session("s-1", 0)]
    summary = audit_records(records, allowed_hosts=["api.test"])
    assert summary["outcome"] == "INCOMPLETE"
    assert any(p["kind"] == "duplicate-session-record" for p in summary["session_problems"])


def test_audit_rejects_noncontiguous_session_sequence() -> None:
    records = [_request("s-1", 1), _request("s-1", 1), _session("s-1", 2)]
    summary = audit_records(records, allowed_hosts=["api.test"])
    assert summary["outcome"] == "INCOMPLETE"
    assert any(p["kind"] == "session-sequence-gap" for p in summary["session_problems"])


@pytest.mark.parametrize("level", [3.9, True, "3", 3.0])
def test_policy_level_rejects_non_integer(level: object) -> None:
    rule = _compile_policy(
        {"id": "r", "kind": "require_truthy", "field": "x", "level": level})
    assert rule is None


def test_policy_level_accepts_integer() -> None:
    rule = _compile_policy(
        {"id": "r", "kind": "require_truthy", "field": "x", "level": 2})
    assert rule is not None


def test_toml_comment_strip_respects_quotes() -> None:
    rules, errors = _parse_simple_toml_rules(
        '[[rules]]\npattern="#[0-9a-f]+"\nlevel=2 # comment\n')
    assert errors == []
    assert rules[0]["pattern"] == "#[0-9a-f]+"
    assert rules[0]["level"] == 2


def test_plan_graph_rejects_bool_step_id() -> None:
    with pytest.raises(PlanGraphError, match="positive integer"):
        step_index([{"id": True, "depends_on": []}])


def test_plan_graph_drops_non_mapping_steps_pinned() -> None:
    # Pinned by test_plan_graph_last_invalid_dependency_and_output_edges:
    # non-mapping entries are dropped, never reinterpreted as steps.
    steps = _steps([{"id": 1, "depends_on": []}, "nope"])
    assert [step["id"] for step in steps] == [1]


def test_plan_graph_rejects_bool_dependency() -> None:
    plan = [
        {"id": 1, "depends_on": [True]},
        {"id": 2, "depends_on": []},
    ]
    with pytest.raises(PlanGraphError, match="positive integer"):
        effective_dependencies(plan)


def test_plan_graph_rejects_bool_required_output_source() -> None:
    with pytest.raises(PlanGraphError, match="positive step id"):
        required_outputs({"id": 2, "requires_outputs": [{"step": True, "name": "o"}]})


@pytest.mark.parametrize("data", [
    {"criteria_count": 2.9},
    {"criteria_count": 2, "format_version": 4.9},
    {"criteria_count": True},
    {"format_version": "4"},
])
def test_seal_numeric_metadata_must_be_exact_ints(data: dict) -> None:
    from supervisor.sealing import SealIntegrityError, _parse_seal_data

    with pytest.raises(SealIntegrityError, match="numeric"):
        _parse_seal_data(data)


def test_agent_from_dict_rejects_malformed_fields() -> None:
    from supervisor.agents import Agent

    with pytest.raises(ValueError):
        Agent.from_dict({"agent_id": "a", "owned_files": "abc.txt"})
    with pytest.raises(ValueError):
        Agent.from_dict({"agent_id": "a", "pid": True})
    with pytest.raises(ValueError):
        Agent.from_dict({"agent_id": "a", "retries": {"1": 2.9}})
    with pytest.raises(ValueError):
        Agent.from_dict({"agent_id": "a", "retries": {"x": 1}})
    with pytest.raises(ValueError):
        Agent.from_dict({"agent_id": "a", "last_heartbeat": "abc"})


def test_agent_from_dict_still_parses_valid_record() -> None:
    from supervisor.agents import Agent

    agent = Agent.from_dict({
        "agent_id": "a", "task_id": "t", "plan_id": "p", "pid": 123,
        "owned_files": ["x.py"], "retries": {"1": 2}, "last_heartbeat": 12.5,
    })
    assert agent.pid == 123
    assert agent.owned_files == {"x.py"}
    assert agent.retries == {1: 2}
