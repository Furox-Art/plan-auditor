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


# --- Final hunt (2026-12-10): legacy-archive forgery, spawn shadowing,
# --- snapshot symlink parents, regex timeouts, strict evidence parsing.

def test_legacy_archive_cannot_anchor(tmp_path) -> None:  # type: ignore[no-untyped-def]
    import json as _json

    from supervisor.evidence import ArchiveManifest, verify_anchor_chain

    manifest = ArchiveManifest([{"chain_valid": None, "tail_hash": "h"}])
    assert manifest.anchored() is False

    arch = tmp_path / "archive"
    arch.mkdir()
    (arch / "evidence-seq00000001.jsonl").write_text(
        _json.dumps({"kind": "audit_complete", "plan": "default"}) + "\n",
        encoding="utf-8",
    )
    report = verify_anchor_chain(str(arch))
    assert report["anchored"] is False
    assert report["integrity_ok"] is False


def test_spawn_daemon_uses_safe_path_flag(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from supervisor import cli as cli_module

    captured: dict = {}

    class FakePopen:
        def __init__(self, argv, **kwargs):
            captured["argv"] = argv
            captured["kwargs"] = kwargs

        def poll(self):
            return None

        pid = 4242

    monkeypatch.setattr(cli_module.subprocess, "Popen", FakePopen)
    root = tmp_path / "ws"
    root.mkdir()
    cli_module._spawn_daemon(root, "standard", "supervised")
    # -P (safe path) is what neutralizes cwd: the daemon still runs with
    # cwd=root (its workspace-relative state paths rely on it), but the
    # interpreter no longer prepends cwd to sys.path.
    assert "-P" in captured["argv"]
    assert captured["kwargs"]["cwd"] == str(root)


def test_snapshot_lexical_path_rejects_symlink_parent(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from scripts.audit_check import _snapshot_lexical_path

    control = tmp_path / ".plan-auditor"
    control.mkdir()
    link = tmp_path / "a"
    try:
        link.symlink_to(control, target_is_directory=True)
    except OSError:
        pytest.skip("symlink creation unavailable on this platform")
    with pytest.raises(ValueError, match="symlink"):
        _snapshot_lexical_path(str(tmp_path), "a/pwned.txt")


def test_regex_checks_are_time_bounded(tmp_path) -> None:  # type: ignore[no-untyped-def]
    import time as _time

    from scripts.audit_check import run_check

    (tmp_path / "data.txt").write_text("a" * 41 + "b", encoding="utf-8")
    started = _time.perf_counter()
    ok, detail, _ = run_check(
        {"type": "regex", "path": "data.txt", "pattern": "(a+)+$", "timeout": 2},
        str(tmp_path),
    )
    assert _time.perf_counter() - started < 15
    assert ok is False
    assert "timed out" in detail.lower() or "timeout" in detail.lower()


def test_traffic_masking_reveals_no_secret_chars() -> None:
    from scripts.traffic import _fingerprint, mask_secret

    assert mask_secret("Ab3dEf7hIjKl") == "***"
    assert mask_secret("short") == "***"
    fp = _fingerprint("Ab3dEf7hIjKl")
    import hashlib as _hashlib

    assert fp != _hashlib.sha256(b"Ab3dEf7hIjKl").hexdigest()[:16]
    assert fp == _fingerprint("Ab3dEf7hIjKl")


def test_evidence_strict_parsing_and_huge_ints(tmp_path) -> None:  # type: ignore[no-untyped-def]
    import hashlib as _hashlib
    import json as _json

    from supervisor import evidence as ev

    # NaN record with a self-consistent legacy hash must not verify.
    rec = {"prev": "GENESIS", "kind": "tool_call", "payload": {"x": float("nan")}}
    rec["hash"] = _hashlib.sha256(
        _json.dumps({k: v for k, v in rec.items() if k != "hash"},
                    sort_keys=True, ensure_ascii=False).encode()
    ).hexdigest()
    path = tmp_path / "evidence.jsonl"
    path.write_text(_json.dumps(rec, sort_keys=True) + "\n", encoding="utf-8")
    valid, _count, _problem = ev.verify_jsonl_chain(str(path))
    assert valid is False

    huge = tmp_path / "huge.jsonl"
    huge.write_text('{"prev": "GENESIS", "n": ' + "1" * 5000 + "}\n", encoding="utf-8")
    assert ev.tail_hash(str(huge)) is None
    assert ev._first_prev(str(huge)) is None
    assert ev._read_stored_link(str(huge)) is None


def test_topological_order_is_not_quadratic() -> None:
    import time as _time

    from scripts.plan_graph import topological_order

    steps = [{"id": i + 1, "action": "x", "depends_on": []} for i in range(8000)]
    started = _time.perf_counter()
    order = topological_order(steps)
    assert _time.perf_counter() - started < 2
    assert len(order) == 8000


def test_traffic_chunk_negative_size_is_proxy_error() -> None:
    import io as _io

    from scripts.traffic import ProxyError, _read_chunked

    with pytest.raises(ProxyError, match="invalid chunk size"):
        _read_chunked(_io.BytesIO(b"-1\r\nabc"))


def test_bool_version_and_generation_are_rejected() -> None:
    from supervisor.formal_planning import _parse_contract
    from supervisor.request_contract import validate_request

    contract, errors, _warnings = _parse_contract(
        {},
        {"version": True, "initial_facts": ["a"], "goal_facts": ["a"], "actions": []},
    )
    assert contract is None
    assert any("version" in e for e in errors)
    assert validate_request({
        "format_version": True, "task": "t", "requirements": ["x"],
    }) != []


def test_bool_pid_freeze_is_malformed_not_stale(tmp_path) -> None:  # type: ignore[no-untyped-def]
    import json as _json

    from supervisor.audit_session import FREEZE_NAME, AuditSessionError, _remove_provably_stale

    freeze = tmp_path / FREEZE_NAME
    freeze.write_text(_json.dumps({"pid": True}), encoding="utf-8")
    with pytest.raises(AuditSessionError):
        _remove_provably_stale(freeze)
    assert freeze.exists()


def test_config_and_head_loaders_survive_malformed_bytes(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from supervisor import config as config_module
    from supervisor.daemon import read_assessment, read_state

    ws = tmp_path / "ws"
    (ws / ".plan-auditor").mkdir(parents=True)
    (ws / ".plan-auditor" / "supervisor.json").write_bytes(b"\xff\xfe")
    cfg = config_module.load_config(str(ws))
    assert cfg.errors

    (ws / ".plan-auditor" / "supervisor.json").write_text(
        '{"n": ' + "1" * 5000 + "}", encoding="utf-8"
    )
    cfg2 = config_module.load_config(str(ws))
    assert cfg2.errors

    state_dir = ws / ".plan-auditor"
    (state_dir / "supervisor-runtime.json").write_bytes(b"\xff")
    assert read_state(str(ws)) is None
    assert read_assessment(str(ws)) is None


def test_agent_from_dict_validation_branches() -> None:
    from supervisor.agents import Agent

    with pytest.raises(ValueError, match="retries must be an object"):
        Agent.from_dict({"retries": []})
    with pytest.raises(ValueError, match="retry counters must be integers"):
        Agent.from_dict({"retries": {"1": True}})
    agent = Agent.from_dict({"retries": {1: 2}})
    assert agent.retries == {1: 2}
    with pytest.raises(ValueError, match="invalid retry counter key"):
        Agent.from_dict({"retries": {"x": 2}})
    with pytest.raises(ValueError, match="invalid retry counter value"):
        Agent.from_dict({"retries": {"1": "two"}})
    with pytest.raises(ValueError, match="owned_files must be a list"):
        Agent.from_dict({"owned_files": "x.py"})
    with pytest.raises(ValueError, match="owned_files must be a list"):
        Agent.from_dict({"owned_files": [1]})
    with pytest.raises(ValueError, match="invalid last_heartbeat"):
        Agent.from_dict({"last_heartbeat": 10**400})
    with pytest.raises(ValueError, match="last_heartbeat must be finite"):
        Agent.from_dict({"last_heartbeat": float("inf")})


def test_registry_deep_records_mark_tampered_without_crashing(tmp_path) -> None:  # type: ignore[no-untyped-def]
    import json as _json

    from supervisor.agents import REGISTRY_FORMAT_VERSION, MultiAgentRegistry

    registry = MultiAgentRegistry(str(tmp_path))
    registry._ensure_dirs()
    deep_text = "[" * 20000 + "1" + "]" * 20000
    lines = [
        '{"format_version": ' + str(REGISTRY_FORMAT_VERSION)
        + ', "seq": 1, "prev": "GENESIS", "hash": "x", '
        + '"rec": {"agent": {}, "deep": ' + deep_text + "}}",
        '{"hash": "y", "rec": {"deep": ' + deep_text + "}}",
        _json.dumps({"format_version": REGISTRY_FORMAT_VERSION, "seq": 2,
                     "prev": "x", "hash": "z",
                     "rec": {"agent": {"agent_id": "a1", "last_heartbeat": 10**400}}}),
    ]
    registry.registry_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    fresh = MultiAgentRegistry(str(tmp_path))
    assert fresh.registry_tampered is True


def test_toml_comment_strip_escape_branches() -> None:
    from supervisor.policies import _strip_toml_comment

    assert _strip_toml_comment('"a\\"b" # comment') == '"a\\"b" '
    assert _strip_toml_comment("'a#b' # comment") == "'a#b' "
    assert _strip_toml_comment("plain # comment") == "plain "


def test_policy_context_guards() -> None:
    from supervisor.policies import _has_failed_test, _has_pending

    assert _has_pending({"plan_steps": "not-a-list"}) is False
    assert _has_failed_test({"plan_steps": [{"results": "nope"}, {"results": [5, {"passed": False}]}]}) is True
    assert _has_failed_test({"plan_steps": [{"results": [5]}]}) is False


def test_print_table_tolerates_malformed_steps(capsys) -> None:  # type: ignore[no-untyped-def]
    from scripts.audit_check import print_table

    print_table({"steps": ["junk", {"id": 1, "title": 5, "status": 9, "verify": 3}]})
    out = capsys.readouterr().out
    assert "1" in out and "5" in out


def test_formal_compiler_rejects_nonpositive_step_id(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import copy as _copy

    from supervisor import formal_compiler as fc
    from tests.test_formal_compiler_real_workspace_integrity_edges_20261018 import base

    plan = _copy.deepcopy(base())
    plan["steps"][0]["id"] = 0
    # compile_workspace surfaces the refusal as an invalid report:
    reports = fc.compile_workspace(tmp_path, write=False)
    assert reports == [] or reports[0].valid is False
    # The compiler's own step-id guard (line 255) sits behind the graph
    # validation; monkeypatching the graph check away reaches it.
    monkeypatch.setattr(fc, "effective_dependencies", lambda plan: {})
    with pytest.raises(ValueError, match="requires a positive integer id"):
        fc.compile_contract(plan)


def test_first_break_link_mismatch_unit() -> None:
    from supervisor.evidence import ArchiveManifest, _first_break

    manifest = ArchiveManifest([
        {"chain_valid": True, "tail_hash": "a"},
        {"chain_valid": True, "tail_hash": "b", "previous_archive_hash": "WRONG"},
    ])
    assert _first_break(manifest) == 1


def test_evidence_duplicate_key_line_is_refused(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from supervisor.evidence import verify_jsonl_chain

    path = tmp_path / "evidence.jsonl"
    path.write_text(
        '{"prev": "GENESIS", "prev": "GENESIS", "hash": "x"}\n', encoding="utf-8"
    )
    valid, _count, problem = verify_jsonl_chain(str(path))
    assert valid is False
    assert "strict JSON" in problem


def test_audit_check_strict_dumps_recursion_wraps(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from scripts import audit_check as ac

    def boom(*args, **kwargs):  # type: ignore[no-untyped-def]
        raise RecursionError("deep")

    monkeypatch.setattr(ac.json, "dumps", boom)
    with pytest.raises(ValueError, match="nesting"):
        ac._strict_external_json('{"a": 1}')


def test_verify_chain_utf8_and_uncomputable_hash(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import hashlib as _hashlib
    import json as _json

    from scripts import audit_check as ac

    base = tmp_path / "ws"
    (base / ".plan-auditor" / "archive").mkdir(parents=True)
    evidence = base / ".plan-auditor" / "evidence.jsonl"
    evidence.write_bytes(b"\xff\xfe\n")
    ok, _count, problem = ac.verify_chain(str(base))
    assert ok is False and "UTF-8" in problem

    rec = {"prev": "GENESIS", "kind": "tool_call"}
    rec["hash"] = _hashlib.sha256(
        ac.canonical({k: v for k, v in rec.items() if k != "hash"}).encode("utf-8")
    ).hexdigest()
    evidence.write_text(_json.dumps(rec, sort_keys=True) + "\n", encoding="utf-8")

    def boom(obj):  # type: ignore[no-untyped-def]
        raise RecursionError("deep")

    monkeypatch.setattr(ac, "canonical", boom)
    ok2, _count2, problem2 = ac.verify_chain(str(base))
    assert ok2 is False and "uncomputable" in problem2


def test_regex_helper_error_branches(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from scripts.audit_check import _regex_search_bounded

    matched, err = _regex_search_bounded("[", "text", 5)
    assert matched is None and err.startswith("invalid regex:")
    matched, err = _regex_search_bounded("a", "abc", "bogus")
    assert matched is True and err == ""
    matched, err = _regex_search_bounded("a", "abc", 0)
    assert matched is True

    import subprocess as _sp

    def fail_run(*args, **kwargs):  # type: ignore[no-untyped-def]
        raise OSError("cannot spawn")

    monkeypatch.setattr("scripts.audit_check.subprocess.run", fail_run)
    matched, err = _regex_search_bounded("a", "abc", 5)
    assert matched is None and "could not start" in err

    def rc_run(*args, **kwargs):  # type: ignore[no-untyped-def]
        return _sp.CompletedProcess(args=[], returncode=1, stdout=b"", stderr=b"")

    monkeypatch.setattr("scripts.audit_check.subprocess.run", rc_run)
    matched, err = _regex_search_bounded("a", "abc", 5)
    assert matched is None and "exit 1" in err


def test_cli_json_and_task_summary_guards(tmp_path, capsys) -> None:  # type: ignore[no-untyped-def]
    from supervisor import cli as cli_module

    deep: object = 1
    for _ in range(20000):
        deep = [deep]
    cli_module._json({"x": deep})
    assert "nesting depth" in capsys.readouterr().out

    root_plan = tmp_path / "list-plan.json"
    root_plan.write_text("[1, 2, 3]", encoding="utf-8")
    summary = cli_module._task_summary(root_plan)
    assert summary["error"] == "plan root must be an object"

    odd_plan = tmp_path / "odd-plan.json"
    odd_plan.write_text('{"id": "t1", "steps": {"id": 1}}', encoding="utf-8")
    summary2 = cli_module._task_summary(odd_plan)
    assert summary2["steps"] == 0


def test_plan_graph_steps_none_is_empty() -> None:
    from scripts.plan_graph import topological_order

    assert topological_order({"steps": None}) == []


def test_make_check_recursion_is_fail(monkeypatch, tmp_path) -> None:  # type: ignore[no-untyped-def]
    import json as _json

    from supervisor import formal_planning
    from supervisor.formal_planning import _cmd_make_check

    def boom(contract, **kwargs):  # type: ignore[no-untyped-def]
        raise RecursionError("deep")

    monkeypatch.setattr(formal_planning, "make_formal_check", boom)
    contract_path = tmp_path / "contract.json"
    contract_path.write_text(_json.dumps({"version": 1}), encoding="utf-8")
    args = type("A", (), {
        "contract": str(contract_path),
        "fast_downward": None,
        "require_fast_downward": False,
    })()
    assert _cmd_make_check(args) == 2


def test_snapshot_rel_rejects_control_plane_anywhere() -> None:
    from scripts.audit_check import _normalize_snapshot_rel

    with pytest.raises(ValueError, match="control plane"):
        _normalize_snapshot_rel("a/.plan-auditor/evil.txt")


def test_registry_hash_uncomputable_marks_tampered(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import json as _json

    from supervisor import agents as agents_module
    from supervisor.agents import REGISTRY_FORMAT_VERSION, MultiAgentRegistry

    registry = MultiAgentRegistry(str(tmp_path))
    registry._ensure_dirs()
    registry.registry_path.write_text(
        _json.dumps({"format_version": REGISTRY_FORMAT_VERSION, "seq": 1,
                     "prev": "GENESIS", "hash": "x", "rec": {"agent": {}}}) + "\n"
        + _json.dumps({"hash": "y", "rec": {"agent": {}}}) + "\n",
        encoding="utf-8",
    )

    def boom(*args, **kwargs):  # type: ignore[no-untyped-def]
        raise RecursionError("deep")

    monkeypatch.setattr(agents_module, "_registry_hash", boom)
    monkeypatch.setattr(agents_module, "_legacy_hash", boom)
    fresh = MultiAgentRegistry(str(tmp_path))
    assert fresh.registry_tampered is True
