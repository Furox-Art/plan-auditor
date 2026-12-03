"""Regressions for strict plan/seal JSON parsing."""
from __future__ import annotations

import json
import subprocess
import sys

import pytest

from scripts import audit_check as core
from supervisor import formal_compiler as compiler
from supervisor import sealing
from supervisor.plans import PlanRef, load_plan_ref
from supervisor.sealing import SealIntegrityError, load_seal


def _load(tmp_path, text: str) -> dict:
    path = tmp_path / "plan.json"
    path.write_text(text, encoding="utf-8")
    return load_plan_ref(PlanRef("default", path))


def test_plan_loader_rejects_duplicate_keys(tmp_path) -> None:
    with pytest.raises(ValueError, match="duplicate plan JSON key"):
        _load(tmp_path, '{"task": "first", "task": "second"}')


def test_plan_loader_rejects_nonstandard_constants(tmp_path) -> None:
    with pytest.raises(ValueError, match="non-standard plan JSON constant"):
        _load(tmp_path, '{"task": NaN, "steps": []}')


def test_plan_loader_rejects_nonfinite_numbers(tmp_path) -> None:
    with pytest.raises(ValueError, match="non-finite plan JSON number"):
        _load(tmp_path, '{"task": "x", "weight": 1e999}')


def test_plan_loader_accepts_finite_numbers(tmp_path) -> None:
    assert _load(tmp_path, '{"task": "x", "weight": 1.5}')["weight"] == 1.5


_VALID_PLAN = {
    "task": "strict reader parity",
    "created": "2026-10-23T00:00:00Z",
    "weight": 1.5,
    "steps": [{
        "id": 1,
        "title": "verify behavior",
        "verify": [{"type": "run", "cmd": "python -c 'print(1)'"}],
    }],
}
_VALID_JSON = json.dumps(_VALID_PLAN)
_INVALID_JSON = [
    pytest.param('{"steps": [], ' + _VALID_JSON[1:], "duplicate plan JSON key: steps", id="duplicate-steps"),
    pytest.param('{"unused": NaN, ' + _VALID_JSON[1:], "non-standard plan JSON constant", id="nan"),
    pytest.param('{"unused": 1e9999, ' + _VALID_JSON[1:], "non-finite plan JSON number", id="overflow"),
    pytest.param("[]", "plan root must be an object", id="non-object"),
    pytest.param('{"task":', "Expecting value", id="malformed"),
]
_CORE_ROUTES = [
    pytest.param(["-m", "supervisor.cli"], id="cli"),
    pytest.param(["-m", "scripts.audit_check"], id="module"),
    pytest.param([core.__file__], id="direct-script"),
]


def _run_cli(tmp_path, route, *args):
    return subprocess.run(
        [sys.executable, *route, *args], cwd=tmp_path,
        capture_output=True, text=True, timeout=30, check=False,
    )


@pytest.mark.parametrize("text,reason", _INVALID_JSON)
@pytest.mark.parametrize("route", _CORE_ROUTES)
def test_validate_and_inspect_reject_identical_untrusted_json(tmp_path, route, text, reason):
    path = tmp_path / ".plan-auditor" / "plan.json"
    path.parent.mkdir()
    path.write_text(text, encoding="utf-8")
    inspect = _run_cli(tmp_path, ["-m", "supervisor.cli"], "plan", "inspect", str(tmp_path))
    validate = _run_cli(tmp_path, route, "validate", str(tmp_path))
    assert inspect.returncode == 1
    assert reason in inspect.stderr
    assert validate.returncode == 1
    assert "HATA:" in validate.stderr
    assert reason in validate.stderr
    assert "Traceback" not in inspect.stderr + validate.stderr
    assert path.read_text(encoding="utf-8") == text
    with pytest.raises(SystemExit, match="HATA:"):
        core.load_plan(str(tmp_path))


@pytest.mark.parametrize("name", [None, "default", "experiment"])
@pytest.mark.parametrize("route", _CORE_ROUTES)
def test_validate_and_inspect_accept_same_valid_plan(tmp_path, route, name):
    path = tmp_path / ".plan-auditor" / (
        "plans/experiment.json" if name == "experiment" else "plan.json"
    )
    path.parent.mkdir(parents=True)
    path.write_text(_VALID_JSON, encoding="utf-8")
    selection = ["--plan", name] if name else []
    inspect = _run_cli(tmp_path, ["-m", "supervisor.cli"], "plan", "inspect", str(tmp_path), *selection)
    validate = _run_cli(tmp_path, route, "validate", str(tmp_path), *selection)
    assert inspect.returncode == 0, inspect.stderr
    assert json.loads(inspect.stdout) == _VALID_PLAN
    assert validate.returncode == 0, validate.stderr
    assert "Schema valid: 1 steps" in validate.stdout
    assert core.load_plan(str(tmp_path), name) == _VALID_PLAN
    assert path.read_text(encoding="utf-8") == _VALID_JSON


def test_seal_loader_rejects_duplicate_keys(tmp_path) -> None:
    path = tmp_path / "seal.json"
    path.write_text('{"format_version": 4, "format_version": 3}', encoding="utf-8")
    with pytest.raises(SealIntegrityError, match="duplicate seal JSON key"):
        load_seal(str(path))


def test_seal_loader_rejects_nonstandard_constants(tmp_path) -> None:
    path = tmp_path / "seal.json"
    path.write_text('{"format_version": Infinity}', encoding="utf-8")
    with pytest.raises(SealIntegrityError, match="non-standard seal JSON constant"):
        load_seal(str(path))


def test_atomic_plan_write_refuses_an_occupied_temp_path(tmp_path) -> None:
    path = tmp_path / "plan.json"
    (tmp_path / "plan.json.formalize.tmp").write_text("occupied", encoding="utf-8")
    with pytest.raises(ValueError, match="temporary plan path already exists"):
        compiler._write_json_atomic(path, {"task": "x"})
    assert not path.exists()


def test_atomic_plan_write_removes_its_temp_file_when_replace_fails(
    tmp_path, monkeypatch
) -> None:
    path = tmp_path / "plan.json"

    def fail_replace(*_args, **_kwargs):
        raise RuntimeError("replace failed")

    monkeypatch.setattr(compiler.os, "replace", fail_replace)
    with pytest.raises(RuntimeError, match="replace failed"):
        compiler._write_json_atomic(path, {"task": "x"})
    assert not (tmp_path / "plan.json.formalize.tmp").exists()
    assert not path.exists()


def test_atomic_seal_write_refuses_an_occupied_temp_path(tmp_path) -> None:
    path = tmp_path / "seal.json"
    (tmp_path / "seal.json.tmp").write_text("occupied", encoding="utf-8")
    with pytest.raises(SealIntegrityError, match="seal temp path already exists"):
        sealing._write_seal_payload({}, path, None)
    assert not path.exists()


def test_atomic_seal_write_removes_its_temp_file_when_replace_fails(
    tmp_path, monkeypatch
) -> None:
    path = tmp_path / "seal.json"

    def fail_replace(*_args, **_kwargs):
        raise RuntimeError("replace failed")

    monkeypatch.setattr(sealing.os, "replace", fail_replace)
    with pytest.raises(RuntimeError, match="replace failed"):
        sealing._write_seal_payload({}, path, None)
    assert not (tmp_path / "seal.json.tmp").exists()
    assert not path.exists()
