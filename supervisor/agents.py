"""L14 — Multi-Agent Orchestrator with persisted, hash-chained shared state.

Registry v2 records are append-only and carry ``seq + prev + hash``. A separate
head checkpoint detects tail truncation when it remains intact. Existing v1
per-record-hash registries are validated and migrated atomically on first
verification/write.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, ContextManager, Dict, List, Optional, Set, Tuple

from scripts.integrity import (
    REGISTRY_HEAD_DOMAIN,
    REGISTRY_RECORD_DOMAIN,
    IntegrityKeyError,
    KeyMaterial,
    make_auth,
    runtime_key,
    verify_auth,
)

REGISTRY_FORMAT_VERSION = 2
REGISTRY_GENESIS = "GENESIS"
REGISTRY_LOCK_TIMEOUT = 5.0
REGISTRY_LOCK_STALE = 30.0


class RegistryIntegrityError(RuntimeError):
    """Raised when a registry mutation is attempted on untrusted state."""


@dataclass
class Agent:
    agent_id: str
    task_id: str
    plan_id: str
    pid: Optional[int] = None
    workspace_root: str = "."
    owned_files: Set[str] = field(default_factory=set)
    current_action: str = ""
    retries: Dict[int, int] = field(default_factory=dict)
    state: str = "active"
    last_heartbeat: float = 0.0

    def to_dict(self) -> Dict:
        return {
            "agent_id": self.agent_id,
            "task_id": self.task_id,
            "plan_id": self.plan_id,
            "pid": self.pid,
            "workspace_root": self.workspace_root,
            "owned_files": sorted(self.owned_files),
            "current_action": self.current_action,
            "retries": {str(k): v for k, v in self.retries.items()},
            "state": self.state,
            "last_heartbeat": self.last_heartbeat,
        }

    @classmethod
    def from_dict(cls, data: Dict) -> "Agent":
        retries_raw = data.get("retries", {})
        if not isinstance(retries_raw, dict):
            raise ValueError("retries must be an object")
        retries: Dict[int, int] = {}
        for key, value in retries_raw.items():
            if isinstance(key, bool) or isinstance(value, bool):
                raise ValueError("retry counters must be integers")
            if isinstance(key, int):
                key_int = key
            elif isinstance(key, str) and re.fullmatch(r"-?\d+", key.strip()):
                key_int = int(key)
            else:
                raise ValueError(f"invalid retry counter key {key!r}")
            if not isinstance(value, int):
                raise ValueError(f"invalid retry counter value {value!r}")
            retries[key_int] = value
        pid_raw = data.get("pid")
        if pid_raw is not None and (isinstance(pid_raw, bool) or not isinstance(pid_raw, int)):
            raise ValueError(f"invalid pid {pid_raw!r}")
        owned_raw = data.get("owned_files", []) or []
        if isinstance(owned_raw, (str, bytes)) or not isinstance(owned_raw, (list, tuple, set)):
            raise ValueError("owned_files must be a list of strings")
        if any(not isinstance(item, str) for item in owned_raw):
            raise ValueError("owned_files must be a list of strings")
        heartbeat_raw = data.get("last_heartbeat", 0.0) or 0.0
        if isinstance(heartbeat_raw, bool) or not isinstance(heartbeat_raw, (int, float)):
            raise ValueError(f"invalid last_heartbeat {heartbeat_raw!r}")
        try:
            heartbeat = float(heartbeat_raw)
        except OverflowError:
            raise ValueError(f"invalid last_heartbeat {heartbeat_raw!r}") from None
        if not math.isfinite(heartbeat):
            raise ValueError("last_heartbeat must be finite")
        return cls(
            agent_id=str(data.get("agent_id", "")),
            task_id=str(data.get("task_id", "")),
            plan_id=str(data.get("plan_id", "")),
            pid=pid_raw,
            workspace_root=str(data.get("workspace_root", ".")),
            owned_files=set(owned_raw),
            current_action=str(data.get("current_action", "")),
            retries=retries,
            state=str(data.get("state", "active")),
            last_heartbeat=heartbeat,
        )


@dataclass
class Conflict:
    file_path: str
    owner_agent: str
    accessor_agent: str
    kind: str = "write_overlap"


def _now() -> float:
    return time.time()


def _canonical(value: Dict) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )


def _registry_hash(seq: int, prev: str, rec: Dict) -> str:
    payload = {
        "format_version": REGISTRY_FORMAT_VERSION,
        "seq": seq,
        "prev": prev,
        "rec": rec,
    }
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def _legacy_hash(rec: Dict) -> str:
    # Exact v1 encoding, retained only so existing registries can be validated
    # before the one-time migration to the chained format.
    return hashlib.sha256(json.dumps(rec, sort_keys=True).encode("utf-8")).hexdigest()


def _registry_auth_payload(envelope: Dict) -> Dict:
    return {k: v for k, v in envelope.items() if k != "auth"}


class MultiAgentRegistry:
    def __init__(self, root: str, owner_timeout: float = 300.0):
        self.root = Path(root).resolve()
        self.pg = self.root / ".plan-auditor"
        self.agents_dir = self.pg / "agents"
        self.registry_path = self.agents_dir / "registry.jsonl"
        self.head_path = self.agents_dir / "registry.head.json"
        self.lock_path = self.agents_dir / "registry.write.lock"
        self.owner_timeout = owner_timeout
        self._agents: Dict[str, Agent] = {}
        self._registry_seq = 0
        self._registry_tail = REGISTRY_GENESIS
        self.registry_tampered = False
        self.registry_legacy = False
        self.registry_problem = ""
        self._refresh_from_disk()

    # Only static declarations live here. The runtime implementations are
    # installed by supervisor.__init__ via the canonical path and PID-aware
    # lock hardeners. Keeping two executable implementations would be unsafe.
    if TYPE_CHECKING:
        def _write_lock(self) -> ContextManager[None]: pass
        def verify_registry_chain(self) -> bool: pass
        def register(self, agent: Agent) -> None: pass
        def unregister(self, agent_id: str) -> None: pass
        def heartbeat(self, agent_id: str, action: str = "") -> None: pass
        def update_ownership(self, agent_id: str, files: Set[str]) -> None: pass
        def claim_files(self, agent_id: str, files: Set[str], mode: str = "parallel-warn") -> Tuple[bool, List[Conflict]]: pass
        def active_agents(self) -> List[Agent]: pass
        def stale_agents(self) -> List[Agent]: pass
        def release_stale_ownership(self) -> List[str]: pass
        def check_conflicts(self, agent_id: str, files: Set[str]) -> List[Conflict]: pass
        def is_lock_stale(self, agent_id: str) -> bool: pass

    def _ensure_dirs(self) -> None:
        self.agents_dir.mkdir(parents=True, exist_ok=True)

    # Runtime registry and lock methods are installed by supervisor.__init__.
    # Their shadowed, pre-hardening implementations were removed to eliminate
    # unreachable and weaker authorization/locking paths.
    def _read_head(self) -> Optional[Dict]:
        if not self.head_path.exists():
            return None
        try:
            value = json.loads(self.head_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeError, RecursionError):
            return {"invalid": True}
        return value if isinstance(value, dict) else {"invalid": True}

    def _write_head(self, seq: int, tail_hash: str) -> None:
        self._ensure_dirs()
        payload = {
            "format_version": REGISTRY_FORMAT_VERSION,
            "seq": seq,
            "hash": tail_hash,
        }
        value = dict(payload)
        key = runtime_key(self.root)
        if key is not None:
            value["auth"] = make_auth(key, REGISTRY_HEAD_DOMAIN, payload)
        tmp = self.head_path.with_name(self.head_path.name + ".tmp")
        with tmp.open("w", encoding="utf-8") as handle:
            handle.write(_canonical(value) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self.head_path)

    @staticmethod
    def _apply_record(agents: Dict[str, Agent], rec: Dict) -> bool:
        raw = rec.get("agent", {})
        if not isinstance(raw, dict):
            return False
        try:
            agent = Agent.from_dict(raw)
        except (TypeError, ValueError, AttributeError):
            return False
        if not agent.agent_id:
            return True
        if rec.get("event") == "leave":
            agents.pop(agent.agent_id, None)
        else:
            agents[agent.agent_id] = agent
        return True

    def _verify_registry_auth(
        self, envelopes: list[tuple[int, Any]] | None = None
    ) -> Tuple[bool, str]:
        try:
            key = runtime_key(self.root)
        except IntegrityKeyError as exc:
            return False, str(exc)

        if key is None:
            if envelopes is not None:
                for _line_no, value in envelopes:
                    if isinstance(value, dict) and value.get("auth") is not None:
                        return False, "authenticated registry requires HMAC key"
            elif self.registry_path.exists():
                try:
                    for line in self.registry_path.read_text(encoding="utf-8").splitlines():
                        if not line.strip():
                            continue
                        value = json.loads(line)
                        if isinstance(value, dict) and value.get("auth") is not None:
                            return False, "authenticated registry requires HMAC key"
                except (OSError, json.JSONDecodeError):
                    return False, "registry authentication scan failed"
            head = self._read_head()
            if isinstance(head, dict) and head.get("auth") is not None:
                return False, "authenticated registry head requires HMAC key"
            if not self.registry_path.exists() and head is not None:
                return False, "registry head exists without records"
            return True, ""

        if not self.head_path.exists():
            return False, "authenticated registry head missing"
        if self.registry_path.exists():
            if envelopes is not None:
                for line_no, envelope in envelopes:
                    if not isinstance(envelope, dict) or not verify_auth(
                        key,
                        REGISTRY_RECORD_DOMAIN,
                        _registry_auth_payload(envelope),
                        envelope.get("auth"),
                    ):
                        return False, f"registry line {line_no} HMAC authentication failed"
            else:
                try:
                    lines = self.registry_path.read_text(encoding="utf-8").splitlines()
                except OSError as exc:
                    return False, "registry unreadable during HMAC verification: %s" % exc
                for line_no, line in enumerate(lines, 1):
                    if not line.strip():
                        continue
                    try:
                        envelope = json.loads(line)
                    except json.JSONDecodeError:
                        return False, "registry line %s is not JSON" % line_no
                    if not isinstance(envelope, dict) or not verify_auth(
                        key,
                        REGISTRY_RECORD_DOMAIN,
                        _registry_auth_payload(envelope),
                        envelope.get("auth"),
                    ):
                        return False, "registry line %s HMAC authentication failed" % line_no
        try:
            head = json.loads(self.head_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return False, "authenticated registry head unreadable"
        if not isinstance(head, dict):
            return False, "authenticated registry head malformed"
        payload = {k: v for k, v in head.items() if k != "auth"}
        if not verify_auth(key, REGISTRY_HEAD_DOMAIN, payload, head.get("auth")):
            return False, "registry head HMAC authentication failed"
        if self.registry_path.exists():
            if payload.get("seq") != self._registry_seq or payload.get("hash") != self._registry_tail:
                return False, "registry authenticated head checkpoint mismatch"
        elif payload.get("seq") != 0 or payload.get("hash") != REGISTRY_GENESIS:
            return False, "empty registry authenticated head mismatch"
        return True, ""

    def _refresh_from_disk(self) -> None:
        agents: Dict[str, Agent] = {}
        tampered = False
        legacy = False
        problem = ""
        seq = 0
        tail = REGISTRY_GENESIS
        saw_v2 = False
        saw_legacy = False
        auth_envelopes: list[tuple[int, Any]] = []

        if self.registry_path.exists():
            try:
                lines = self.registry_path.read_text(
                    encoding="utf-8", errors="replace"
                ).splitlines()
            except OSError as exc:
                lines = []
                tampered = True
                problem = "registry unreadable: %s" % type(exc).__name__

            for line_no, line in enumerate(lines, 1):
                if not line.strip():
                    continue
                try:
                    envelope = json.loads(line)
                except (ValueError, RecursionError):
                    tampered = True
                    problem = problem or "line %s is not JSON" % line_no
                    continue
                if not isinstance(envelope, dict):
                    tampered = True
                    problem = problem or "line %s envelope is not an object" % line_no
                    continue
                auth_envelopes.append((line_no, envelope))
                rec = envelope.get("rec")
                if not isinstance(rec, dict):
                    tampered = True
                    problem = problem or "line %s rec is not an object" % line_no
                    continue

                is_v2 = (
                    envelope.get("format_version") == REGISTRY_FORMAT_VERSION
                    and isinstance(envelope.get("seq"), int)
                    and not isinstance(envelope.get("seq"), bool)
                    and isinstance(envelope.get("prev"), str)
                )
                if is_v2:
                    if saw_legacy:
                        tampered = True
                        problem = problem or "mixed legacy/v2 registry format"
                    saw_v2 = True
                    current_seq = envelope.get("seq")
                    actual_hash = envelope.get("hash")
                    if current_seq != seq + 1:
                        tampered = True
                        problem = problem or "line %s sequence discontinuity" % line_no
                    if envelope.get("prev") != tail:
                        tampered = True
                        problem = problem or "line %s prev hash mismatch" % line_no
                    try:
                        expected_hash = _registry_hash(current_seq, envelope.get("prev"), rec)
                    except (ValueError, RecursionError):
                        tampered = True
                        problem = problem or f"line {line_no} hash uncomputable"
                        continue
                    if actual_hash != expected_hash:
                        tampered = True
                        problem = problem or "line %s hash mismatch" % line_no
                    seq = current_seq
                    tail = actual_hash if isinstance(actual_hash, str) else ""
                else:
                    if saw_v2:
                        tampered = True
                        problem = problem or "mixed v2/legacy registry format"
                    saw_legacy = True
                    legacy = True
                    try:
                        expected_hash = _legacy_hash(rec)
                    except (ValueError, RecursionError):
                        tampered = True
                        problem = problem or f"legacy line {line_no} hash uncomputable"
                        continue
                    if envelope.get("hash") != expected_hash:
                        tampered = True
                        problem = problem or "legacy line %s hash mismatch" % line_no

                if not self._apply_record(agents, rec):
                    tampered = True
                    problem = problem or "line %s record is malformed" % line_no

            head = self._read_head()
            if saw_v2:
                if not isinstance(head, dict) or head.get("invalid"):
                    tampered = True
                    problem = problem or "registry head checkpoint missing or invalid"
                elif (
                    head.get("format_version") != REGISTRY_FORMAT_VERSION
                    or head.get("seq") != seq
                    or head.get("hash") != tail
                ):
                    tampered = True
                    problem = problem or "registry head checkpoint mismatch"
            elif saw_legacy:
                if head is not None:
                    tampered = True
                    problem = problem or "legacy registry unexpectedly has v2 head checkpoint"
            elif head is not None:
                tampered = True
                problem = problem or "registry head exists without records"
        elif self.head_path.exists():
            # Authenticated mode uses a signed seq=0/GENESIS checkpoint even
            # before the first registry event. HMAC validation below decides
            # whether that empty checkpoint is trusted.
            head = self._read_head()
            if not (
                isinstance(head, dict)
                and head.get("format_version") == REGISTRY_FORMAT_VERSION
                and head.get("seq") == 0
                and head.get("hash") == REGISTRY_GENESIS
            ):
                tampered = True
                problem = "registry log missing while head checkpoint exists"

        self._agents = agents
        self._registry_seq = seq
        self._registry_tail = tail
        self.registry_tampered = tampered
        self.registry_legacy = legacy
        self.registry_problem = problem
        if not self.registry_tampered:
            auth_ok, auth_problem = self._verify_registry_auth(auth_envelopes)
            if not auth_ok:
                self.registry_tampered = True
                self.registry_problem = auth_problem

    def _legacy_records(self) -> List[Dict]:
        records: List[Dict] = []
        if not self.registry_path.exists():
            return records
        for line_no, line in enumerate(
            self.registry_path.read_text(encoding="utf-8", errors="strict").splitlines(), 1
        ):
            if not line.strip():
                continue
            envelope = json.loads(line)
            if not isinstance(envelope, dict) or not isinstance(envelope.get("rec"), dict):
                raise RegistryIntegrityError("legacy registry line %s malformed" % line_no)
            rec = envelope["rec"]
            if envelope.get("hash") != _legacy_hash(rec):
                raise RegistryIntegrityError("legacy registry line %s hash mismatch" % line_no)
            if "seq" in envelope or "prev" in envelope or "format_version" in envelope:
                raise RegistryIntegrityError("legacy registry contains mixed-format record")
            records.append(rec)
        return records

    def _migrate_legacy_locked(self) -> None:
        records = self._legacy_records()
        tmp = self.registry_path.with_name(self.registry_path.name + ".v2.tmp")
        seq = 0
        prev = REGISTRY_GENESIS
        with tmp.open("w", encoding="utf-8") as handle:
            for rec in records:
                seq += 1
                current_hash = _registry_hash(seq, prev, rec)
                envelope = {
                    "format_version": REGISTRY_FORMAT_VERSION,
                    "seq": seq,
                    "prev": prev,
                    "hash": current_hash,
                    "rec": rec,
                }
                handle.write(_canonical(envelope) + "\n")
                prev = current_hash
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self.registry_path)
        if records:
            self._write_head(seq, prev)
        elif self.head_path.exists():
            self.head_path.unlink()


    def write_lock(self, agent_id: str) -> Optional[Path]:
        self._ensure_dirs()
        lock_path = self.agents_dir / ("%s.lock" % agent_id)
        try:
            lock_path.write_text(
                json.dumps({"agent_id": agent_id, "pid": os.getpid(), "ts": _now()}),
                encoding="utf-8",
            )
            return lock_path
        except OSError:
            return None


def initialize_registry_auth(root: str | Path, key: KeyMaterial) -> None:
    """Validate current registry state, normalize v1 to v2, and HMAC-sign it."""
    root_path = Path(root).resolve()
    agents_dir = root_path / ".plan-auditor" / "agents"
    agents_dir.mkdir(parents=True, exist_ok=True)
    registry_path = agents_dir / "registry.jsonl"
    head_path = agents_dir / "registry.head.json"
    envelopes: List[Dict] = []

    if registry_path.exists():
        raw_values: List[Dict] = []
        for line_no, line in enumerate(
            registry_path.read_text(encoding="utf-8", errors="strict").splitlines(), 1
        ):
            if not line.strip():
                continue
            value = json.loads(line)
            if not isinstance(value, dict) or not isinstance(value.get("rec"), dict):
                raise RegistryIntegrityError("registry line %s malformed" % line_no)
            raw_values.append(value)

        v2 = all(
            value.get("format_version") == REGISTRY_FORMAT_VERSION
            and isinstance(value.get("seq"), int)
            and isinstance(value.get("prev"), str)
            for value in raw_values
        ) if raw_values else True
        legacy = all(
            "format_version" not in value and "seq" not in value and "prev" not in value
            for value in raw_values
        ) if raw_values else False
        if raw_values and not (v2 or legacy):
            raise RegistryIntegrityError("mixed or unknown registry format")

        seq = 0
        prev = REGISTRY_GENESIS
        if legacy:
            for line_no, value in enumerate(raw_values, 1):
                rec = value["rec"]
                if value.get("hash") != _legacy_hash(rec):
                    raise RegistryIntegrityError("legacy registry line %s hash mismatch" % line_no)
                seq += 1
                current_hash = _registry_hash(seq, prev, rec)
                envelope = {
                    "format_version": REGISTRY_FORMAT_VERSION,
                    "seq": seq,
                    "prev": prev,
                    "hash": current_hash,
                    "rec": rec,
                }
                envelopes.append(envelope)
                prev = current_hash
        else:
            for line_no, value in enumerate(raw_values, 1):
                rec = value["rec"]
                seq += 1
                if value.get("seq") != seq or value.get("prev") != prev:
                    raise RegistryIntegrityError("registry line %s sequence/prev mismatch" % line_no)
                expected = _registry_hash(seq, prev, rec)
                if value.get("hash") != expected:
                    raise RegistryIntegrityError("registry line %s hash mismatch" % line_no)
                envelope = {k: v for k, v in value.items() if k != "auth"}
                envelopes.append(envelope)
                prev = expected

            if raw_values:
                try:
                    existing_head = json.loads(head_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError) as exc:
                    raise RegistryIntegrityError(
                        "v2 registry head missing or invalid before HMAC init"
                    ) from exc
                if (
                    not isinstance(existing_head, dict)
                    or existing_head.get("seq") != seq
                    or existing_head.get("hash") != prev
                ):
                    raise RegistryIntegrityError("v2 registry head mismatch before HMAC init")
    else:
        seq = 0
        prev = REGISTRY_GENESIS

    for envelope in envelopes:
        envelope["auth"] = make_auth(
            key, REGISTRY_RECORD_DOMAIN, _registry_auth_payload(envelope)
        )
    if envelopes:
        tmp = registry_path.with_name(registry_path.name + ".auth.tmp")
        tmp.write_text("".join(_canonical(value) + "\n" for value in envelopes), encoding="utf-8")
        os.replace(tmp, registry_path)
    elif registry_path.exists():
        registry_path.write_text("", encoding="utf-8")

    head_payload = {
        "format_version": REGISTRY_FORMAT_VERSION,
        "seq": seq,
        "hash": prev,
    }
    head = dict(head_payload)
    head["auth"] = make_auth(key, REGISTRY_HEAD_DOMAIN, head_payload)
    tmp_head = head_path.with_name(head_path.name + ".auth.tmp")
    tmp_head.write_text(_canonical(head) + "\n", encoding="utf-8")
    os.replace(tmp_head, head_path)


def _windows_pid_alive(pid: int) -> bool:
    """Probe a Windows process without sending a signal or mutating it."""
    try:
        import ctypes
        import ctypes.wintypes

        process_query_limited_information = 0x1000
        still_active = 259
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
        open_process = kernel32.OpenProcess
        open_process.argtypes = [ctypes.wintypes.DWORD, ctypes.wintypes.BOOL, ctypes.wintypes.DWORD]
        open_process.restype = ctypes.wintypes.HANDLE
        get_exit_code = kernel32.GetExitCodeProcess
        get_exit_code.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(ctypes.wintypes.DWORD)]
        get_exit_code.restype = ctypes.wintypes.BOOL
        close_handle = kernel32.CloseHandle
        close_handle.argtypes = [ctypes.wintypes.HANDLE]
        close_handle.restype = ctypes.wintypes.BOOL

        handle = open_process(process_query_limited_information, False, pid)
        if not handle:
            return False
        try:
            code = ctypes.wintypes.DWORD()
            if not get_exit_code(handle, ctypes.byref(code)):
                return False
            return code.value == still_active
        finally:
            close_handle(handle)
    except (AttributeError, OSError, ValueError):
        return False


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        # os.kill(pid, 0) is CTRL_C_EVENT on Windows, not a probe.
        return _windows_pid_alive(pid)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False
