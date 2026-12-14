"""Canonical serialization, plan-contract hashing and seal addressing.

This module owns every byte-level decision a digest or HMAC depends on. It is
standard-library only, so the deterministic core stays dependency-free, and it
lives in ``scripts`` so both ``scripts`` and ``supervisor`` hash a plan exactly
the same way.

Canonical JSON is sorted-key, minimal-whitespace and non-escaping separators, so
two structurally equal documents always produce identical bytes. That removes
key-order and pretty-print ambiguity from every signature input in the project.

A plan is untrusted input until a format-v4 (or newer) seal binds its full
verification contract. The plan's ``traffic`` block is part of that contract, so
its schema validation lives here as well (``validate_traffic_contract``);
``exec_trust`` enforces the seal before anything executes.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover - type checkers see the single package import
    from scripts.plan_graph import effective_dependencies
else:
    try:
        from scripts.plan_graph import effective_dependencies
    except ImportError:
        # Direct-script execution puts ``scripts/`` itself on sys.path, so the
        # module is importable unprefixed. Keeping the runtime fallback preserves
        # ``python scripts/audit_check.py``; binding it in one branch keeps
        # static analysis from seeing the name twice.
        from plan_graph import effective_dependencies

PG_DIR = ".plan-auditor"

#: Field in an activated request contract holding ``{plan_key: plan_hash}``, the
#: cryptographic binding from the host request back to the plans it approves. A
#: workspace may seal several plans under one request, so the binding is per plan.
REQUEST_PLAN_BINDING_FIELD = "plan_contract_sha256s"

SEAL_FORMAT_VERSION = 4
#: Seals older than this do not bind the full contract and cannot authorise
#: execution. They still require the explicit migration/reseal step.
MINIMUM_TRUSTED_SEAL_FORMAT = 4

PLAN_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

#: Schema limits for the sealed ``traffic`` block's ``allowed_hosts`` list.
MAX_ALLOWED_HOSTS = 256
_ALLOWED_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*$")

#: Recovery instructions quoted verbatim in trust failures so the operator is
#: told exactly which command establishes trust instead of guessing.
SEALING_HINT = (
    "run 'plan-auditor plan verify <workspace>' to seal this plan, then "
    "'plan-auditor request init <workspace> --file <host-request.json>'"
)


class PlanTrustError(RuntimeError):
    """A plan is not sealed/authorised, so its commands must not execute."""


def canonical_json(value: Any) -> str:
    """Return canonical JSON text for any digest or HMAC input."""
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def canonical_digest(value: Any) -> str:
    """SHA-256 of ``value``'s canonical JSON encoding."""
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def payload_without_auth(value: dict[str, Any]) -> dict[str, Any]:
    """Strip the ``auth`` envelope so a MAC never covers itself."""
    return {k: v for k, v in value.items() if k != "auth"}


def validate_plan_name(name: str | None) -> str | None:
    """Return a safe named-plan basename, or ``None`` for the default plan."""
    if name in (None, "", "default"):
        return None
    value = str(name)
    if value in {".", ".."} or not PLAN_NAME_RE.fullmatch(value):
        raise ValueError("invalid plan name; only [A-Za-z0-9._-] and a safe basename are allowed")
    if "/" in value or "\\" in value:
        raise ValueError("invalid plan name; cannot contain a path separator")
    return value


def validate_traffic_contract(value: Any) -> list[str]:
    """Schema errors for a plan's ``traffic`` block, in deterministic order."""
    if not isinstance(value, dict):
        return ["must be an object"]
    errors: list[str] = []
    unknown = sorted(set(value) - {"allowed_hosts"})
    if unknown:
        errors.append(f"unknown key(s): {', '.join(unknown)}")
    hosts = value.get("allowed_hosts")
    if not isinstance(hosts, list) or not hosts:
        errors.append("allowed_hosts must be a non-empty list of host names")
        return errors
    if len(hosts) > MAX_ALLOWED_HOSTS:
        errors.append(f"allowed_hosts cannot exceed {MAX_ALLOWED_HOSTS} entries")
    for index, host in enumerate(hosts):
        if not isinstance(host, str) or not host.strip():
            errors.append(f"allowed_hosts[{index}] must be a non-empty string")
        elif not _ALLOWED_HOST_RE.fullmatch(host.strip()):
            errors.append(
                f"allowed_hosts[{index}] must be a host name without a scheme, port, or path"
            )
    return errors


def contract_step(step: dict[str, Any]) -> dict[str, Any]:
    """Project the sealed portion of a step, excluding mutable runtime status."""
    return {
        "id": step.get("id"),
        "title": copy.deepcopy(step.get("title")),
        "depends_on": copy.deepcopy(step.get("depends_on")),
        "requires_outputs": copy.deepcopy(step.get("requires_outputs", [])),
        "outputs": copy.deepcopy(step.get("outputs", [])),
        "covers": copy.deepcopy(step.get("covers", [])),
        "verify": copy.deepcopy([c for c in step.get("verify", []) if isinstance(c, dict)]),
    }


def _shallow_copy(value: Any) -> Any:
    """One-level copy for the serialize-only hash paths (values are read, never mutated)."""
    if isinstance(value, list):
        return list(value)
    if isinstance(value, dict):
        return dict(value)
    return value


def _contract_step_shallow(step: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": step.get("id"),
        "title": step.get("title"),
        "depends_on": _shallow_copy(step.get("depends_on")),
        "requires_outputs": _shallow_copy(step.get("requires_outputs", [])),
        "outputs": _shallow_copy(step.get("outputs", [])),
        "covers": _shallow_copy(step.get("covers", [])),
        "verify": [dict(c) for c in step.get("verify", []) if isinstance(c, dict)],
    }


def _contract_plan_shallow(plan: dict[str, Any]) -> dict[str, Any]:
    try:
        dependencies = effective_dependencies(plan)
    except Exception:
        dependencies = {}
    steps: list[dict[str, Any]] = []
    for step in plan.get("steps", []):
        if not isinstance(step, dict):
            continue
        contracted = _contract_step_shallow(step)
        sid = step.get("id")
        if isinstance(sid, int) and sid in dependencies:
            contracted["depends_on"] = list(dependencies[sid])
        steps.append(contracted)
    contracted = {
        "task": _shallow_copy(plan.get("task")),
        "requirements": _shallow_copy(plan.get("requirements")),
        "required_tools": _shallow_copy(plan.get("required_tools", [])),
        "steps": steps,
    }
    if "traffic" in plan:
        contracted["traffic"] = _shallow_copy(plan.get("traffic"))
    return contracted


def _legacy_v3_contract_plan_shallow(plan: dict[str, Any]) -> dict[str, Any]:
    return {
        "task": _shallow_copy(plan.get("task")),
        "requirements": _shallow_copy(plan.get("requirements")),
        "required_tools": _shallow_copy(plan.get("required_tools", [])),
        "steps": [
            _contract_step_shallow(step) for step in plan.get("steps", []) if isinstance(step, dict)
        ],
    }


def legacy_v3_contract_plan(plan: dict[str, Any]) -> dict[str, Any]:
    """Reproduce the exact v2.1.0/v3 seal hashing contract.

    v3 stored raw ``depends_on`` values. v4 canonicalizes the effective graph,
    so genuine legacy seals must be self-checked with the historical encoding
    before they can be migrated.
    """
    return {
        "task": copy.deepcopy(plan.get("task")),
        "requirements": copy.deepcopy(plan.get("requirements")),
        "required_tools": copy.deepcopy(plan.get("required_tools", [])),
        "steps": [contract_step(step) for step in plan.get("steps", []) if isinstance(step, dict)],
    }


def legacy_v3_plan_hash(plan: dict[str, Any]) -> str:
    return canonical_digest(_legacy_v3_contract_plan_shallow(plan))


def contract_plan(plan: dict[str, Any]) -> dict[str, Any]:
    """Return the v4 sealed contract: task, requirements, tools and the DAG."""
    try:
        dependencies = effective_dependencies(plan)
    except Exception:
        # An invalid graph has no effective dependencies. Callers validate the
        # graph separately, and a plan that reaches here fails closed on the
        # resulting hash mismatch rather than being silently sealed.
        dependencies = {}
    steps: list[dict[str, Any]] = []
    for step in plan.get("steps", []):
        if not isinstance(step, dict):
            continue
        contracted = contract_step(step)
        sid = step.get("id")
        if isinstance(sid, int) and sid in dependencies:
            contracted["depends_on"] = copy.deepcopy(dependencies[sid])
        steps.append(contracted)
    contracted = {
        "task": copy.deepcopy(plan.get("task")),
        "requirements": copy.deepcopy(plan.get("requirements")),
        "required_tools": copy.deepcopy(plan.get("required_tools", [])),
        "steps": steps,
    }
    # Conditional so every plan sealed before this field existed keeps its exact
    # byte-level contract hash. Once declared, the outbound-traffic scope is part
    # of the sealed contract and cannot be widened without a new approval.
    if "traffic" in plan:
        contracted["traffic"] = copy.deepcopy(plan.get("traffic"))
    return contracted


def canonical_plan(plan: dict[str, Any]) -> str:
    return canonical_json(_contract_plan_shallow(plan))


def plan_hash(plan: dict[str, Any]) -> str:
    """SHA-256 of the canonical v4 contract — the value a seal must carry."""
    return hashlib.sha256(canonical_plan(plan).encode("utf-8")).hexdigest()


def seal_path(base: str | os.PathLike[str], name: str | None = None) -> str:
    """Resolve the seal that authorises ``name`` under ``base``."""
    safe = validate_plan_name(name)
    root = os.path.realpath(os.fspath(base))
    if safe is None:
        return os.path.join(root, PG_DIR, "seal.json")
    container = os.path.realpath(os.path.join(root, PG_DIR, "seals"))
    target = os.path.realpath(os.path.join(container, safe + ".json"))
    if os.path.commonpath([container, target]) != container:
        raise ValueError("seal path escapes .plan-auditor/seals")
    return target
