"""L8 — full plan-contract sealing, scope control, monotonic verification, and HMAC auth."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from scripts.contract import (
    SEAL_FORMAT_VERSION,
    canonical_json,
    canonical_plan,
    contract_plan,
    legacy_v3_plan_hash,
    plan_hash,
)
from scripts.integrity import (
    IntegrityKeyError,
    KeyMaterial,
    SEAL_DOMAIN,
    make_auth,
    runtime_key,
    verify_auth,
)

from .control_plane import ControlPlanePathError, confined_workspace_path

__all__ = [
    "SEAL_FORMAT_VERSION",
    "Seal",
    "SealIntegrityError",
    "canonical_plan",
    "check_environment",
    "check_monotonic",
    "contract_plan",
    "initialize_seal_auth",
    "legacy_v3_plan_hash",
    "load_seal",
    "plan_hash",
    "save_seal",
    "seal_plan",
]

#: Canonical JSON is defined once, in :mod:`scripts.contract`, so a seal written
#: here verifies byte-for-byte in the deterministic core and vice versa.
_canonical = canonical_json


class SealIntegrityError(RuntimeError):
    pass


#: Distinguishes "this seal predates the traffic contract" from an explicit
#: ``traffic: null``. Adding the key to every payload would change the HMAC of
#: every existing seal, so absence must stay byte-identical.
_ABSENT = object()


@dataclass
class Seal:
    plan_id: str
    sealed_at: str
    plan_hash: str
    criteria_count: int
    steps: List[Dict]
    task: Any = None
    requirements: Any = None
    required_tools: Any = None
    environment: Dict[str, Any] | None = None
    traffic: Any = _ABSENT
    format_version: int = SEAL_FORMAT_VERSION
    auth: Optional[Dict[str, str]] = None

    def payload(self) -> Dict[str, Any]:
        value = {
            "format_version": self.format_version,
            "plan_id": self.plan_id,
            "sealed_at": self.sealed_at,
            "plan_hash": self.plan_hash,
            "criteria_count": self.criteria_count,
            "task": copy.deepcopy(self.task),
            "requirements": copy.deepcopy(self.requirements),
            "required_tools": copy.deepcopy(self.required_tools),
            "environment": copy.deepcopy(self.environment or {}),
            "steps": copy.deepcopy(self.steps),
        }
        if self.traffic is not _ABSENT:
            value["traffic"] = copy.deepcopy(self.traffic)
        return value

    def to_dict(self) -> Dict[str, Any]:
        value = self.payload()
        if self.auth is not None:
            value["auth"] = copy.deepcopy(self.auth)
        return value

    def as_plan(self) -> Dict[str, Any]:
        plan = {
            "task": copy.deepcopy(self.task),
            "requirements": copy.deepcopy(self.requirements),
            "required_tools": copy.deepcopy(self.required_tools or []),
            "steps": copy.deepcopy(self.steps),
        }
        if self.traffic is not _ABSENT:
            plan["traffic"] = copy.deepcopy(self.traffic)
        return plan


def _criteria_count(plan: Dict[str, Any]) -> int:
    total = 0
    for step in plan.get("steps", []):
        if not isinstance(step, dict):
            continue
        total += len([c for c in step.get("verify", []) if isinstance(c, dict)])
        for output in step.get("outputs", []) or []:
            if isinstance(output, dict):
                total += len([c for c in output.get("verify", []) or [] if isinstance(c, dict)])
    return total


def seal_plan(plan: Dict, plan_id: str, sealed_at: str,
              environment: Optional[Dict[str, Any]] = None) -> Seal:
    contracted = contract_plan(plan)
    return Seal(
        plan_id=plan_id,
        sealed_at=sealed_at,
        plan_hash=hashlib.sha256(_canonical(contracted).encode("utf-8")).hexdigest(),
        criteria_count=_criteria_count(contracted),
        task=copy.deepcopy(contracted.get("task")),
        requirements=copy.deepcopy(contracted.get("requirements")),
        required_tools=copy.deepcopy(contracted.get("required_tools", [])),
        environment=copy.deepcopy(environment or {}),
        traffic=(
            copy.deepcopy(contracted["traffic"]) if "traffic" in contracted else _ABSENT
        ),
        steps=copy.deepcopy(contracted.get("steps", [])),
    )


@dataclass
class MonotonicCheck:
    ok: bool
    violations: List[str]
    improvements: List[str]


def _multiset_contains(before: List[Any], after: List[Any]) -> bool:
    from collections import Counter

    remaining = Counter(_canonical(item) for item in after)
    for item in before:
        encoded = _canonical(item)
        if remaining[encoded] <= 0:
            return False
        remaining[encoded] -= 1
    return True


def _same_multiset(left: List[Any], right: List[Any]) -> bool:
    return len(left) == len(right) and _multiset_contains(left, right)


def _output_map(step: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    result: Dict[str, Dict[str, Any]] = {}
    for item in step.get("outputs", []) or []:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            result[item["name"]] = item
    return result


def check_monotonic(before: Dict, after: Dict) -> MonotonicCheck:
    """Allow proof strengthening while freezing host-approved execution scope.

    Safe automatic strengthening is limited to extra deterministic verification
    checks, extra dependencies and extra required-output prerequisites. New
    steps, requirements, tools, coverage assignments or declared outputs change
    the execution/request scope and therefore require a new host-approved request
    generation rather than silently becoming the new seal baseline.
    """
    violations: List[str] = []
    improvements: List[str] = []

    before_steps_list = [s for s in before.get("steps", []) if isinstance(s, dict)]
    after_steps_list = [s for s in after.get("steps", []) if isinstance(s, dict)]
    before_ids = [s.get("id") for s in before_steps_list]
    after_ids = [s.get("id") for s in after_steps_list]
    if after_ids != before_ids:
        violations.append(
            "sealed step scope/order/identity changed; adding or removing steps requires a new host-approved request generation"
        )

    before_steps = {s.get("id"): s for s in before_steps_list}
    after_steps = {s.get("id"): s for s in after_steps_list}
    for sid, step in before_steps.items():
        current = after_steps.get(sid)
        if current is None:
            violations.append(f"step {sid} removed after seal")
            continue
        if step.get("title") != current.get("title"):
            violations.append(f"step {sid}: sealed title changed")

        before_checks = [c for c in step.get("verify", []) if isinstance(c, dict)]
        after_checks = [c for c in current.get("verify", []) if isinstance(c, dict)]
        if not _multiset_contains(before_checks, after_checks):
            violations.append(f"step {sid}: sealed verification check removed or modified")
        elif len(after_checks) > len(before_checks):
            improvements.append(f"step {sid}: verification checks increased")

        before_deps = list(step.get("depends_on") or [])
        after_deps = list(current.get("depends_on") or [])
        if not _multiset_contains(before_deps, after_deps):
            violations.append(f"step {sid}: sealed dependency removed or modified")
        elif len(after_deps) > len(before_deps):
            improvements.append(f"step {sid}: dependencies tightened")

        before_required = list(step.get("requires_outputs") or [])
        after_required = list(current.get("requires_outputs") or [])
        if not _multiset_contains(before_required, after_required):
            violations.append(f"step {sid}: sealed required output removed or modified")
        elif len(after_required) > len(before_required):
            improvements.append(f"step {sid}: required outputs increased")

        before_covers = list(step.get("covers") or [])
        after_covers = list(current.get("covers") or [])
        if not _same_multiset(before_covers, after_covers):
            violations.append(
                f"step {sid}: sealed requirement coverage changed; coverage scope requires host approval"
            )

        before_outputs = _output_map(step)
        after_outputs = _output_map(current)
        if set(after_outputs) != set(before_outputs):
            violations.append(
                f"step {sid}: declared output scope changed; adding/removing outputs requires host approval"
            )
        for name, output in before_outputs.items():
            now = after_outputs.get(name)
            if now is None:
                continue
            before_meta = {k: v for k, v in output.items() if k != "verify"}
            after_meta = {k: v for k, v in now.items() if k != "verify"}
            if before_meta != after_meta:
                violations.append(f"step {sid}: sealed output {name!r} metadata changed")
            before_output_checks = [c for c in output.get("verify", []) if isinstance(c, dict)]
            after_output_checks = [c for c in now.get("verify", []) if isinstance(c, dict)]
            if not _multiset_contains(before_output_checks, after_output_checks):
                violations.append(f"step {sid}: sealed output {name!r} verification weakened")
            elif len(after_output_checks) > len(before_output_checks):
                improvements.append(f"step {sid}: output {name!r} verification checks increased")

    if before.get("task") != after.get("task"):
        violations.append("plan field 'task' changed after seal")

    before_req = before.get("requirements")
    after_req = after.get("requirements")
    if isinstance(before_req, list) and isinstance(after_req, list):
        if not _same_multiset(before_req, after_req):
            violations.append(
                "sealed requirement scope changed; adding/removing/modifying requirements requires host approval"
            )
    elif before_req != after_req:
        violations.append("plan field 'requirements' changed after seal")

    before_tools = list(before.get("required_tools") or [])
    after_tools = list(after.get("required_tools") or [])
    if not _same_multiset(before_tools, after_tools):
        violations.append(
            "sealed required-tool scope changed; adding/removing tools requires host approval"
        )

    if _traffic_scope(before.get("traffic")) != _traffic_scope(after.get("traffic")):
        violations.append(
            "sealed outbound-traffic scope changed; allowed hosts require host approval"
        )

    return MonotonicCheck(ok=not violations, violations=violations, improvements=improvements)


def _traffic_scope(value: Any) -> Any:
    """Normalize host order/case so only a real scope change is a violation."""
    if not isinstance(value, dict):
        return value
    hosts = value.get("allowed_hosts")
    if isinstance(hosts, list):
        return {
            **value,
            "allowed_hosts": sorted(
                {str(host).strip().lower() for host in hosts if isinstance(host, str)}
            ),
        }
    return value


def check_environment(seal: Seal, current: Dict[str, Any]) -> MonotonicCheck:
    expected = seal.environment or {}
    if expected == current:
        return MonotonicCheck(True, [], [])
    return MonotonicCheck(
        False,
        [f"sealed supervisor environment changed: expected {expected!r}, current {current!r}"],
        [],
    )


def _workspace_from_seal(path: Path) -> Path:
    # Locate the lexical .plan-auditor component first; resolving the entire path
    # before doing so would let a symlinked control-plane parent redefine root.
    absolute = path.expanduser().absolute()
    parts = absolute.parts
    try:
        index = len(parts) - 1 - list(reversed(parts)).index(".plan-auditor")
    except ValueError as exc:
        raise SealIntegrityError(f"seal path is not under .plan-auditor: {absolute}") from exc
    workspace = Path(*parts[:index]).resolve()
    try:
        relative = absolute.relative_to(workspace)
        confined_workspace_path(workspace, relative)
    except (ValueError, ControlPlanePathError) as exc:
        raise SealIntegrityError(f"unsafe seal control-plane path: {absolute}: {exc}") from exc
    return workspace


def _parse_seal_data(data: Dict[str, Any]) -> Seal:
    criteria_count = data.get("criteria_count", 0)
    format_version = data.get("format_version", 1)
    if (
        isinstance(criteria_count, bool) or not isinstance(criteria_count, int)
        or isinstance(format_version, bool) or not isinstance(format_version, int)
    ):
        raise SealIntegrityError(
            "invalid seal numeric metadata: criteria_count and format_version "
            "must be integers")
    return Seal(
        plan_id=data.get("plan_id", ""),
        sealed_at=data.get("sealed_at", ""),
        plan_hash=data.get("plan_hash", ""),
        criteria_count=criteria_count,
        task=copy.deepcopy(data.get("task")),
        requirements=copy.deepcopy(data.get("requirements")),
        required_tools=copy.deepcopy(data.get("required_tools", [])),
        environment=copy.deepcopy(data.get("environment", {})),
        traffic=copy.deepcopy(data["traffic"]) if "traffic" in data else _ABSENT,
        steps=copy.deepcopy(data.get("steps", [])),
        format_version=format_version,
        auth=copy.deepcopy(data.get("auth")) if isinstance(data.get("auth"), dict) else None,
    )


def _validate_seal_self_consistency(seal: Seal) -> None:
    if seal.format_version == 3:
        expected_hash = legacy_v3_plan_hash(seal.as_plan())
    elif seal.format_version >= 4:
        expected_hash = plan_hash(seal.as_plan())
    else:
        return
    if not isinstance(seal.plan_hash, str) or seal.plan_hash != expected_hash:
        raise SealIntegrityError("plan seal contract hash mismatch")
    expected_count = _criteria_count(seal.as_plan())
    if seal.criteria_count != expected_count:
        raise SealIntegrityError("plan seal criteria_count mismatch")


def _unique_seal_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    values: dict[str, Any] = {}
    for key, value in pairs:
        if key in values:
            raise ValueError(f"duplicate seal JSON key: {key}")
        values[key] = value
    return values


def _reject_seal_constant(value: str) -> None:
    raise ValueError(f"non-standard seal JSON constant: {value}")


def _parse_seal_json(text: str) -> Any:
    return json.loads(
        text,
        object_pairs_hook=_unique_seal_keys,
        parse_constant=_reject_seal_constant,
    )


def load_seal(path: str) -> Optional[Seal]:
    target = Path(path)
    try:
        data = _parse_seal_json(target.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (json.JSONDecodeError, OSError, TypeError, ValueError) as exc:
        raise SealIntegrityError(f"invalid seal file: {exc}") from exc
    if not isinstance(data, dict):
        raise SealIntegrityError("seal root must be an object")
    seal = _parse_seal_data(data)
    _validate_seal_self_consistency(seal)
    root = _workspace_from_seal(target)
    try:
        key = runtime_key(root)
    except IntegrityKeyError as exc:
        raise SealIntegrityError(str(exc)) from exc
    payload = seal.payload()
    if key is not None:
        if not verify_auth(key, SEAL_DOMAIN, payload, data.get("auth")):
            raise SealIntegrityError("plan seal HMAC authentication failed")
    elif data.get("auth") is not None:
        raise SealIntegrityError("authenticated plan seal requires HMAC key")
    return seal


def _write_seal_payload(payload: Dict[str, Any], path: Path, key: Optional[KeyMaterial]) -> None:
    value = copy.deepcopy(payload)
    if key is not None:
        value["auth"] = make_auth(key, SEAL_DOMAIN, payload)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(tmp, flags, 0o600)
    except FileExistsError as exc:
        if tmp.is_symlink():
            raise SealIntegrityError(f"refusing symlinked seal temp path: {tmp}") from exc
        raise SealIntegrityError(f"seal temp path already exists: {tmp}") from exc
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(value, indent=2, ensure_ascii=False))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def save_seal(seal: Seal, path: str) -> None:
    target = Path(path)
    root = _workspace_from_seal(target)
    _validate_seal_self_consistency(seal)
    try:
        key = runtime_key(root)
    except IntegrityKeyError as exc:
        raise SealIntegrityError(str(exc)) from exc
    _write_seal_payload(seal.payload(), target, key)


def initialize_seal_auth(root: str | Path, key: KeyMaterial) -> None:
    workspace = Path(root).resolve()
    candidates: List[Path] = []
    try:
        default = confined_workspace_path(workspace, ".plan-auditor/seal.json")
        seals = confined_workspace_path(workspace, ".plan-auditor/seals", require_directory=True)
    except ControlPlanePathError as exc:
        raise SealIntegrityError(str(exc)) from exc
    if default.is_file():
        candidates.append(default)
    if seals.is_dir():
        # Sort by raw name: Path ordering is case-insensitive on Windows, so
        # seal authentication order would otherwise differ per OS.
        for path in sorted(seals.iterdir(), key=lambda entry: entry.name):
            if path.suffix.lower() != ".json":
                continue
            if path.is_symlink() or not path.is_file():
                raise SealIntegrityError(f"unsafe seal entry: {path}")
            candidates.append(path)
    for path in candidates:
        try:
            data = _parse_seal_json(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise SealIntegrityError(f"cannot authenticate invalid seal {path.name}: {exc}") from exc
        if not isinstance(data, dict):
            raise SealIntegrityError(f"cannot authenticate invalid seal {path.name}")
        seal = _parse_seal_data(data)
        _validate_seal_self_consistency(seal)
        payload = {k: v for k, v in data.items() if k != "auth"}
        _write_seal_payload(payload, path, key)
