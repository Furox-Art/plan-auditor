# plan-auditor

[![plan-audit gate](https://github.com/Furox-Art/plan-auditor/actions/workflows/plan-audit.yml/badge.svg)](https://github.com/Furox-Art/plan-auditor/actions/workflows/plan-audit.yml)
[![release](https://github.com/Furox-Art/plan-auditor/actions/workflows/release.yml/badge.svg)](https://github.com/Furox-Art/plan-auditor/actions/workflows/release.yml)
[![PyPI](https://img.shields.io/pypi/v/plan-auditor)](https://pypi.org/project/plan-auditor/)
[![Python](https://img.shields.io/pypi/pyversions/plan-auditor)](https://pypi.org/project/plan-auditor/)
[![npm](https://img.shields.io/npm/v/plan-auditor)](https://www.npmjs.com/package/plan-auditor)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Download numbers live on the package pages themselves, where they are always current:
[PyPI](https://pypi.org/project/plan-auditor/) |
[npm](https://www.npmjs.com/package/plan-auditor)

**An AI agent says "done." This tool makes "done" mean "here is the command output that proves it."**

## The problem

Ask a coding agent to change something and it reports success with confident prose.
Sometimes it never ran the tests. Sometimes it ran them once, failed, and edited the
test until it went green. What you are left with is narration, and narration looks
identical to a result until you re-run everything yourself.

## The solution

Verification runs in a **separate process with its own check implementation**, so the
implementing agent's claims carry no weight — only sealed command output does.

- Every step is a machine-checkable requirement, not a prose bullet.
- Every step needs at least one **behavioral** check (`run`, `pytest`, `exec`). A
  file-existence check can never verify a step on its own.
- Output is appended to a SHA-256 hash-chained log, and completion claims
  require that chain to be **HMAC-authenticated**. A hash chain alone is only
  tamper-evident — anyone with write access to the workspace can rebuild an
  identical one — so configure `PLAN_AUDITOR_HMAC_KEY` (or
  `PLAN_AUDITOR_HMAC_KEY_FILE` pointing outside the workspace) and run
  `plan-auditor integrity init .` before the audit you intend to claim. Records
  written without a key carry `"auth": {"alg": "none"}` and never pass the
  completion gate.
- The plan's verification contract is **sealed** on approval and can only be strengthened afterwards, never weakened.
- A failed check fails closed: `audit` exits non-zero until every check really passes.

There is no LLM in the verification path, and no network call — except the opt-in
traffic watch (loopback HTTPS proxy, off unless started; see SECURITY.md).

## Who it is for

- Anyone who ships AI-generated code and needs receipts before merge.
- Agent-skill authors who want a gate an agent cannot talk its way past.
- Teams adding a required CI step for "the agent must prove it".
- Researchers who want LLM-free STRIPS/PDDL-style reachability checks over a plan.

## Install

```bash
pipx install plan-auditor          # isolated CLI, recommended
pip install plan-auditor           # into the current environment / virtualenv
npm install -g plan-auditor        # Node launcher (needs Python on PATH)
```

Python 3.11+; no third-party runtime dependencies. The npm package is a thin Node
launcher (needs Node.js 22.14+ and Python on `PATH`); examples call it `python` — use a
virtualenv providing `python` where only `python3` ships. In CI, add
`- uses: Furox-Art/plan-auditor@main` with `path: .` (see
[integrations](https://github.com/Furox-Art/plan-auditor/blob/main/docs/integrations.md));
initialize integrity first for authenticated evidence.
**Release status:** `2.6.6` on PyPI (PEP 740 attested) and npm (Sigstore SLSA provenance);
per-channel measurements in
[docs/release-status.md](https://github.com/Furox-Art/plan-auditor/blob/main/docs/release-status.md).

## Quick start (verified, 5 minutes)

`tests/test_readme_quickstart.py` runs these commands in the plan-audit and
release test suites and compares the transcript to real output (64-hex hashes
are masked to `<sha256>` in the main comparison; a second test checks the
documented digests appear unnormalised in the output), so drift in commands
or wording fails CI. Copy the two files verbatim — `request-source.json` is the input to the `request_sha256` below.

**1. Create the project and the plan.**

```bash
mkdir plan-auditor-demo && cd plan-auditor-demo
mkdir .plan-auditor
printf '# Demo project\n' > README.md
```

`.plan-auditor/plan.json`, and `request-source.json` beside it (in the demo
root, not inside `.plan-auditor/`) — the host-owned statement of what you
asked for, sealed on activation so the agent cannot restate it:

```json
{
  "task": "Prove README.md exists and prints its first line",
  "created": "2026-07-24T00:00:00",
  "requirements": [{ "id": "REQ-001", "description": "README.md must exist in the project root and print its first line.", "priority": "must" }],
  "steps": [{
    "id": 1, "title": "README.md exists and is readable", "covers": ["REQ-001"], "status": "pending",
    "verify": [
      { "type": "file_exists", "path": "README.md" },
      { "type": "run", "cmd": "python -c \"print(open('README.md', encoding='utf-8').read().strip())\"", "expect_exit": 0 }
    ]
  }]
}
```

```json
{
  "format_version": 1,
  "task": "Prove README.md exists and prints its first line",
  "requirements": [{
    "id": "REQ-001", "description": "README.md must exist in the project root and print its first line.", "priority": "must",
    "acceptance_checks": [
      { "type": "file_exists", "path": "README.md" },
      { "type": "run", "cmd": "python -c \"print(open('README.md', encoding='utf-8').read().strip())\"", "expect_exit": 0 }
    ]
  }]
}
```

**2. Run the gate.**

```bash
plan-auditor request init . --file request-source.json
plan-auditor plan verify .
plan-auditor run . 1

# Before claiming completion, authenticate the evidence chain. A keyless chain
# is only tamper-evident — anyone with write access can rebuild it — so the
# gate never treats it as proof. Generate the key OUTSIDE the workspace and
# point the environment at it:
python -c "import os, pathlib; d = pathlib.Path.home()/'.plan-auditor'; d.mkdir(exist_ok=True); (d/'plan-auditor-hmac.key').write_bytes(b'plan-auditor: ' + os.urandom(48))"
export PLAN_AUDITOR_HMAC_KEY_FILE="$HOME/.plan-auditor/plan-auditor-hmac.key"
plan-auditor integrity init .
plan-auditor audit .
```

Real output. A lone `...` marks fields omitted for length; every other line is verbatim,
and every JSON level that is not elided lists exactly the keys the tool emits.

```console
$ plan-auditor request init . --file request-source.json
{
  "activated": true,
  "valid": true,
  "reason": "request contract active",
  "request_sha256": "d39e577eb0577d8c0c81231fdd7fc559d1c6045ecc5e5bd3a00e7e8f2f49197b",
  "authenticated": false
}
$ plan-auditor plan verify .
{
  "plans": {
    ...
  },
  "outcome": "PASS"
}
$ plan-auditor run . 1
[OK ] step 1: README.md exists and is readable (attempt 1/3)
       - passed | README.md EXISTS
       - passed | exit=0 (expected 0)
$ plan-auditor integrity init .
{
  "authenticated": true,
  ...
}
$ plan-auditor audit .
{
  "outcome": "PASS",
  "plans": {
    "default": "PASS"
  },
  "deterministic_core": "fresh audit PASS for every active plan under workspace-wide freeze",
  "gate": {
    "outcome": "PASS",
    ...
  }
}
```

Scoped omission: the elided fields are the plan-inspection block and `seal`, the per-step
progress lines and verdict table, and the gate's remaining fields including
`policy_findings`, `verdict` and `seal_ok`. [docs/cli.md](https://github.com/Furox-Art/plan-auditor/blob/main/docs/cli.md)
shows each command's full output.

`audit` re-runs every check in a fresh subprocess, and only exit code `0` means the work is
proven. Progress lines are English human-readable output; the JSON verdict
is the stable machine interface, so parse `"outcome"`.

## How it works

Fifteen layers, arranged so a weaker signal can never overrule a stronger one. Two
facts carry the design: **L10 (`scripts/audit_check.py`) is the only component that can
mark a step `verified`**, and **L13 (`gate.py`) is the only one that emits a final
`PASS`/`FAIL`/`UNKNOWN`**. Everything else feeds those two.

| Band | Layers | Role |
|---|---|---|
| Sense | L0 `events`, L1 `requirements`, L2 `workspace`, L5 `plan_verifier` | Read the task, the tree and the plan |
| Decide | L3 `policies`, L4 `goals`, L7 `priority` | Deterministic rules; subsumption authority |
| Protect | L8 `sealing`, L9 `watchdog`, L11 `evidence`, L12 `adversarial` | Seal, monitor, chain, propose |
| Execute | **L10 `audit_check`**, L6 `lifecycle` | Run real checks; drive the state machine |
| Gate | **L13 `gate`**, L14 `agents` | Emit the verdict; coordinate parallel agents |

A failure at subsumption level N cannot be overridden by a PASS from any higher level.
Per-layer detail, profiles (`light`/`standard`/`strict`), run modes
(`serial`/`parallel-warn`/`parallel-strict`) and LLM tiers (`NO_LLM`, `SMALL_LOCAL`,
`STRONG_LOCAL`, `REMOTE`) are in
[docs/architecture.md](https://github.com/Furox-Art/plan-auditor/blob/main/docs/architecture.md).

## Use it as an Agent Skill

The skill is `SKILL.md` plus `scripts/`, `references/` and `hooks/`, from a checkout
or a `pip` install (pip keeps `scripts/` top-level, the rest under `plan_auditor_skill/`).
Copy them into your host's skills directory — `~/.claude/`, `~/.commandcode/`,
`~/.config/opencode/` or `~/.codex/`, each with a `skills/plan-auditor/` subdirectory.
`hooks/gate_hook.py` is the primary hook gate; `scripts/stop_gate.py` (Claude Code) delegates
to the same `evaluate_workspace`. Wire each host's blocking hook to one.
Per-host paths and CI wiring:
[docs/integrations.md](https://github.com/Furox-Art/plan-auditor/blob/main/docs/integrations.md).

## Documentation

Reading order starts at [docs/index.md](https://github.com/Furox-Art/plan-auditor/blob/main/docs/index.md).

| You want | Go to |
|---|---|
| A verified task end to end; troubleshooting per real error | [quickstart](https://github.com/Furox-Art/plan-auditor/blob/main/docs/quickstart.md) |
| Every subcommand, real invocations, exit codes `0`/`1`/`2`/`3` | [cli](https://github.com/Furox-Art/plan-auditor/blob/main/docs/cli.md) |
| Per-layer detail, profiles, run modes, LLM tiers | [architecture](https://github.com/Furox-Art/plan-auditor/blob/main/docs/architecture.md) |
| What the tool writes into `.plan-auditor/`, and why | [workspace artifacts](https://github.com/Furox-Art/plan-auditor/blob/main/docs/workspace-artifacts.md) |
| Step DAGs, formal planning, threat model, deployment isolation | [dependency graph](https://github.com/Furox-Art/plan-auditor/blob/main/docs/dependency-graph.md) · [formal planning](https://github.com/Furox-Art/plan-auditor/blob/main/docs/formal-planning.md) · [threat model](https://github.com/Furox-Art/plan-auditor/blob/main/docs/threat-model.md) · [deployment isolation](https://github.com/Furox-Art/plan-auditor/blob/main/docs/deployment-isolation.md) |
| Skill hosts, blocking hooks, CI | [integrations](https://github.com/Furox-Art/plan-auditor/blob/main/docs/integrations.md) |
| Published versions, defects, attestations; what is measurable | [release status](https://github.com/Furox-Art/plan-auditor/blob/main/docs/release-status.md) · [benchmark](https://github.com/Furox-Art/plan-auditor/blob/main/docs/benchmark.md) |
| Plan schema and check types | [plan-format.md](https://github.com/Furox-Art/plan-auditor/blob/main/references/plan-format.md) |

Entry points: the `plan-auditor` CLI (`request`, `plan`, `evidence`, `integrity`,
`supervisor`, `task`, `agents`, `run`, `validate`, `audit`, `traffic`, `doctor`); the core
`python scripts/audit_check.py` (`validate`, `run`, `audit`, `status`, `snapshot`,
`rollback`); and `plan-auditor-formalize`, `plan-auditor-formal` (`verify`,
`export-pddl`, `make-check`) and `plan-auditor-migrate-seal`. The supervisor
daemon (`plan-auditor supervisor start|stop|status`) persists assessments in
the background; see [cli.md](https://github.com/Furox-Art/plan-auditor/blob/main/docs/cli.md).

Check types are `run`, `exec`, `pytest`, `regex` and `file_exists`; `regex` and
`file_exists` are non-behavioural and cannot verify a step alone. Exit codes are `0`
proven, `1` failed, `2` blocked, `3` `UNKNOWN` — and `3` withholds completion rather than
passing it. The npm launcher mirrors them and fails closed. Runnable example:
[`examples/fib/`](https://github.com/Furox-Art/plan-auditor/tree/main/examples/fib).

The rendered documentation site is live at https://furox-art.github.io/plan-auditor/.
The docs workflow (`.github/workflows/docs.yml`) builds it with
`mkdocs build --site-dir site` and deploys the artifact to GitHub Pages via
`actions/deploy-pages` on every push to `main`. To preview locally, run
`python -m pip install mkdocs-material && mkdocs serve`. Files GitHub already renders:
[SKILL.md](https://github.com/Furox-Art/plan-auditor/blob/main/SKILL.md) ·
[CONTRIBUTING.md](https://github.com/Furox-Art/plan-auditor/blob/main/CONTRIBUTING.md) ·
[CHANGELOG.md](https://github.com/Furox-Art/plan-auditor/blob/main/CHANGELOG.md) ·
[SECURITY.md](https://github.com/Furox-Art/plan-auditor/blob/main/SECURITY.md)

## Honest limits

- **Not an OS sandbox.** In a normal install the agent and the verifier run as the
  same OS user.
- Evidence is **tamper-evident**, not tamper-proof; HMAC integrity is only as strong
  as the secrecy of the key.
- It verifies that *declared, checkable* requirements were met. Domain meaning that
  cannot be a deterministic check is reviewed by a human, not guessed.
- The npm package needs Python on `PATH`. npm tarballs carry a Sigstore SLSA
  provenance attestation for 2.6.3, 2.6.5 and 2.6.6; 2.6.4 was published without
  attestation on both registries and cannot be backfilled.
  Its `dist.signatures` block is still **not** provenance (a registry transport signature); verify against `dist.integrity`.
  PyPI carries a PEP 740 provenance attestation.
- No comparison against other tools has been measured, no telemetry is collected,
  and no download or usage figure is printed anywhere in this repository.
- Maintained by one person, with no external contributors yet. That means
  slow review, not unwanted contributions.

## Releasing

Both registries release from `main`: a push touching
`.github/pypi-release-trigger` triggers both workflows, while each
`workflow_dispatch` fires only the one workflow you dispatch. `release.yml` publishes to PyPI over OIDC
trusted publishing only (no PyPI token in secrets); `npm-publish.yml` publishes to npm
with `--provenance` (an explicit `use_token_fallback` dispatch swaps in `NPM_TOKEN`
and cannot produce provenance). Jobs gate on `github.ref == 'refs/heads/main'`; the
version-lockstep check requires one version across every source first. After publish,
`sign-release.yml` attaches a cosign-signed source archive to the GitHub Release
(triggered by the PyPI release workflow's success; skipped when no GitHub
Release/tag exists or the archive is already signed).
Details: [release status](https://github.com/Furox-Art/plan-auditor/blob/main/docs/release-status.md#how-a-release-happens).

## Related projects

Part of the Furox scientific-computing portfolio: independently versioned projects that pair agent-facing interfaces (MCP servers and Agent Skills) with deterministic, fail-closed verification.

- [scientific-computing-system](https://github.com/Furox-Art/scientific-computing-system) — zero-dependency Python numerics with run manifests.
- [scientific-computing-system-2.0](https://github.com/Furox-Art/scientific-computing-system-2.0) — NumPy/SciPy/pandas build with replayable fit records.
- [scientific-toolkit](https://github.com/Furox-Art/scientific-toolkit) — MCP gateway over 15 local tools (14 remote plus the local-only `plan_auditor_audit`) and a catalog of 13 public projects.
- [axiomize](https://github.com/Furox-Art/axiomize) — unit-checked modeling engine with SBML, CellML and Modelica export.
- [axiomize-quantum-skills-2.0](https://github.com/Furox-Art/axiomize-quantum-skills-2.0) — modeling engine plus quantum-inspired reasoning bundle.
- [quantum-reasoning-skill](https://github.com/Furox-Art/quantum-reasoning-skill) — agent skill that keeps competing hypotheses alive.
- [nomosguard](https://github.com/Furox-Art/evidence-ledger-policy-gate) — deterministic security decision layer with a hash-chained ledger.
- [eq-layer](https://github.com/Furox-Art/eq-layer) — interaction-policy layer that decides how an agent speaks.
- [literature-evidence-mcp](https://github.com/Furox-Art/literature-evidence-mcp) — literature MCP server with a hash-chained evidence ledger.
- [repocraft](https://github.com/Furox-Art/deterministic-recipe-scaffolder) — byte-deterministic project scaffolding.
