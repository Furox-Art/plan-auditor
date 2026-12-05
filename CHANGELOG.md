# Changelog

All notable changes to plan-auditor. Versions are published to PyPI and npm.

## Unreleased

### Fixed

- `safe_relative` in `scripts/audit_check.py` and `canonical_owned_path` in
  `supervisor/agents_hardening.py` reject absolute paths under both path
  flavours on every host: POSIX-absolute `/tmp/...` paths no longer slip
  through validation on Windows (ntpath calls them drive-relative), and
  Windows drive/UNC paths no longer slip through on POSIX. The Windows-only
  skip in the ownership-confinement test is removed; the contract is now
  cross-platform, with new tests pinning both dialects.

### Docs

- The Python support floor in README, `docs/quickstart.md`, `package.json` and
  CONTRIBUTING now says 3.11, matching `requires-python = ">=3.11"` (3.10 was
  dropped in 2.6.4).

### CI

- The `windows-unit-tests` job runs the full suite on `windows-latest` across
  the same 3.11/3.12/3.13 matrix as `python-compat`, plus the Fibonacci
  regression. The documented registry-lock quarantine is unchanged and still
  enforced by every Linux job.
- The ruff and mypy ratchet baselines were re-recorded against the tools CI
  actually pins. The mypy baseline had been recorded with mypy 1.18.2 while
  `lint.yml` installs 2.4.0, and both baselines had drifted below the current
  tree, so the ratchets were granting 120 findings of unused headroom
  (ruff 861 -> 779, mypy 434 -> 396) — enough for a real regression to land
  without failing. `quality_ratchet.py` now enforces `EXPECTED_TOOL_VERSIONS`,
  which was declared but never referenced, so a baseline recorded under a
  different tool release fails loudly instead of silently granting headroom.

### Added

- Mutation-testing configuration (`[tool.mutmut]`) targeting the core modules,
  with a runner that reinstalls the mutated checkout to honour the
  installed-distribution contract, and a contributor guide in CONTRIBUTING.md.
  mutmut stays a development-only tool; runtime dependencies remain empty.

## 2.6.6 — 2026-12-05

- Maintenance release: no behaviour change. The version moves to 2.6.6 in
  `pyproject.toml`, `supervisor/__init__.py`, `package.json`, `SKILL.md`,
  `CITATION.cff`, `codemeta.json` and `.github/pypi-release-trigger`. README,
  SECURITY.md, `docs/index.md` and `docs/release-status.md` move with it, and
  so does the attestation guard pin. The npm publish guard only publishes from
  a version-bump commit, so the bump is the release.

## 2.6.5 — 2026-11-08

- The 2.6.4 tree failed every release gate for reasons the bump itself created:
  `SKILL.md` still said 2.6.3 (version lockstep), README/SECURITY/docs still
  called 2.6.3 the current release, the metadata test still expected the 3.10
  classifier the support-floor bump removed, and `py311` turned 19 `UP017` plus
  3 `UP042` findings into new ratchet debt. All four are fixed here; the shipped
  version moves to 2.6.5 so the npm publish guard sees a version-bump commit
  with content it can prove.
- `tests/test_deterministic_hardening.py` fakes the `datetime` module; its
  namespace now carries `UTC`, which the `datetime.UTC` alias in
  `scripts/audit_check.py` needs.

## 2.6.4 — 2026-11-07

- Python 3.10 support dropped: `requires-python` is now `>=3.11`, the 3.10
  classifier and the `python-compat` matrix entry are gone, and the ruff
  `target-version` follows (`py311`). No code change; the portfolio is
  consolidating on a single support floor and 3.10 is out of upstream support.

## 2.6.3 — 2026-10-21

This entry summarises the 53 commits since 2.6.2, including the six commits
labelled `security:`.

### Security

- Reject ambiguous trust-seal JSON before any execution instead of
  interpreting it permissively (`db8820b`).
- Reject ambiguous integrity markers and Stop-hook workspace input
  (`92b4c85`).
- Reject ambiguous supervisor configuration and audit evidence
  (`b1e9da8`).
- Reject ambiguous assessment JSON and cover legacy seal migration
  (`cdd841a`).
- Bound strict request and workspace JSON and write it atomically
  (`8b4f8de`).
- Reject duplicate requirement IDs and detach plan criteria so one plan
  cannot claim another plan's evidence (`256d428`).

### Fixed

- Reject fabricated requirement coverage and restore the strict CI quality
  ratchets (`6b7970a`).
- Deterministic evidence hardening: the head checkpoint is the O(1) source
  for chain tail/count, interrupted appends heal only when exactly one
  record behind, stale locks are stolen only when their PID is provably
  gone on this host, and rotation/snapshot names carry a monotonic sequence
  (`3fc2fcd`).
- Fail closed on malformed authoritative requests and covering-step
  structures (`06bdb11`), malformed formal anchors and STRIPS PDDL branches
  (`7b44cf4`), malformed audit evidence in the orchestrator (`bc1f3fd`),
  and non-object agent lock JSON (`c8fdb81`).
- Preserve Git porcelain status while verifying formal and OS gates
  (`14adf07`).
- Create the missing GitHub releases, repair mojibake and correct the
  codemeta version (`b62b6bd`); resolve the open CodeQL code-scanning
  alerts (`ebce269`).
- Require full statement and branch coverage without skipped tests, with
  added orchestrator, evidence, registry, daemon and Windows/POSIX
  fail-closed test matrices (`89c3cf3`, `52f0bad` and the remaining test
  commits in this release).

### CI

- Add CodeQL analysis and resolve subpath action pins (`b9d76b0`), then fix
  the resulting code-scanning alerts (`ebce269`).
- Cache test dependencies in the build, lint, plan-audit and wheel-smoke
  workflows while retaining full plan audits (`f159379`).

### Docs

- Repair double-encoded UTF-8 in the README (`0f7f381`) and remaining
  mojibake, plus a duplicated 2.6.1 CHANGELOG heading (`b62b6bd`).
- Update the release-status version references to 2.6.3 in README,
  SECURITY.md, docs/index.md, docs/release-status.md, SKILL.md,
  CITATION.cff and codemeta.json.

## 2.6.2 — Exit-code contract and doc guards

### Refactoring

- The CLI exit-code contract is now one module (`supervisor/exit_codes.py`) with
  the four documented meanings (0 verification passed, 1 verification failed,
  2 request refused, 3 undetermined). The 48 literal returns scattered through
  `cli.py` are gone; `tests/test_exit_codes.py` pins `docs/cli.md`'s table to
  the enum so the two can no longer drift.
- `supervisor/assessment.py` (the daemon-assessment persistence from the H3
  finding) now reaches the release line: the assessment is HMAC-signed over a
  dedicated domain, carries an evidence binding (key id, record count, chain
  tail) recomputed on read, and a keyless state stores UNKNOWN — never a
  PASS-shaped verdict a forged file could satisfy.

### Tests

- `tests/test_doc_commands.py`: every command named in docs/README (including
  nested and core-entry-point forms) is checked against the live parser's
  recursive subcommand set, so a renamed command can no longer leave a
  documented flow pointing at nothing.
- docs/benchmark.md now documents the authenticated flow (HMAC setup,
  `integrity init`, exit-code legend), and the test asserts it stays.

## 2.6.1 — Second-round audit findings (post-2.6.0)

### Security

- The standalone core entry point (`python scripts/audit_check.py audit .`,
  documented in README and docs/cli.md) accepted keyless evidence and printed
  `RESULT: audit PASSED` with exit 0, while the supervisor CLI refused. The two
  entry points now hold one rule: completion requires HMAC-authenticated
  evidence, and the core fails closed with a message naming the missing key and
  `plan-auditor integrity init .`.
- The hook replay test now reproduces the actual reported bypass — key active,
  head checkpoint present, chain rebuilt with `alg: none` — instead of
  re-testing the keyless case. Regression tests for both core entry points
  (`tests/test_audit_check.py`).

### Performance

- Evidence-head updates are incremental: appending a record no longer re-reads
  the whole log to count and tail it (O(N^2) across a run, ~125k line reads on a
  500-step plan). The committed checkpoint supplies count and tail in O(1); a
  full scan runs only on the first append, rotation, and the explicit
  verifier. `test_evidence_head_update_is_incremental` pins it.

### CI

- Two dead guards are now wired into `lint.yml`: the workflow-permission
  negative control and the README size baseline. Both ran for several releases
  without a caller, which is exactly how a gate drifts to "always pass"; the
  README budget was raised deliberately 248 -> 266 lines and is recorded as
  such in this entry.
- `check_attestation_claims.py`'s version pin is part of the release process
  now (it named `2.4.3` while the tree was at `2.6.0`, and no check could see
  the drift).

### Docs

- Stale release references pinned to the current version: README release
  status, SECURITY, docs/index.md, docs/release-status.md and CONTRIBUTING.md
  (`npm run test:tarball` no longer exists; `test:gate` is the real script).
- README now states the gate truth: `hooks/gate_hook.py` is the primary gate,
  with `scripts/stop_gate.py` as the second documented entry point; the old
  claim of "no per-host adapter files" contradicted stop_gate.py.
- SKILL.md rule 12 records the HMAC requirement for completion evidence.

## 2.6.0 — Audit hardening (medium/low findings)

### Housekeeping — audit hardening

- Closes the findings of the full-repository audit: patched the concrete
  defects (correctness, fail-closed behaviour, platform independence),
  wired every standalone guard into CI, removed dead or duplicated code
  paths, and pinned every doc claim to a test so it cannot silently
  drift again. Regression tests fail without the corresponding fix.

## 2.5.0 — Completion gate requires authenticated evidence

### Security

- **C1 — keyless evidence could pass the completion gate.** The hash chain
  proves records were not *edited* after writing, but without an external HMAC
  key it can be rebuilt identically by anyone with write access to the
  workspace. The hook gate treated a rebuilt chain exactly like a genuine one.
  `scripts/audit_check.py` now separates the two claims: `verify_chain` reports
  chain integrity, the new `evidence_is_authenticated` reports whether records
  are attributable to a key holder, and `deterministic_passed` includes that
  verdict. Every record written without a key carries an explicit
  `"auth": {"alg": "none"}` descriptor; absence of authentication is reported,
  never assumed.
- **H1 — a plain `plan verify` re-sealed plans under an activated request
  contract.** `--reseal` was refused after activation, but re-verifying an
  already-sealed workspace with a changed plan still rewrote the seal. Sealing
  under an activation now requires a new host-approved request generation, for
  `--reseal` and plain re-verify alike.
- **H2 — the orchestrator threshold drifted from the contract.** The workspace
  gate hard-coded `format_version < 3` while every other gate enforced
  `MINIMUM_TRUSTED_SEAL_FORMAT` (4); both now read the shared constant.

### Changed (behaviour)

- In a keyless workspace the hook no longer reports PASS: it exits non-zero
  and names the missing `PLAN_AUDITOR_HMAC_KEY` / `PLAN_AUDITOR_HMAC_KEY_FILE`
  configuration plus `plan-auditor integrity init` as the recovery step.
  Configure a key before the first audit you intend to claim. This is a
  deliberate fail-closed behaviour change; the five rules in `docs/index.md`
  now state it as a rule.
- `plan verify`'s output for each plan gains the evidence authentication
  verdict (`plans.<key>.evidence.authenticated` /
  `.authentication_problem`), and the workspace report gains
  `evidence.authenticated`.

### Compatibility

- Hash-chain format, seal format, and request-contract format are unchanged.
  Workspaces sealed without a key keep verifying as tamper-evident state; they
  simply no longer satisfy the completion gate until a key is configured and
  `plan-auditor integrity init .` upgrades the existing state.

### Tests

- `tests/test_evidence_authentication.py`: unsigned records carry `alg: none`,
  a keyless chain is reported as unauthenticated while still chain-valid, an
  HMAC-backed chain is reported as authenticated, a configured key without a
  marker fails closed, and an invented auth descriptor is rejected.
- `tests/test_hooks.py`: PASS requires the authenticated flow; two new gate
  tests replay the exact bypass (full chain rewrite, `auth: none`) and confirm
  the hook refuses.
- Regressions for H1 (re-seal after activation is rejected) and H2
  (legacy seal rejected at the shared threshold).

## 2.4.6 — Release alignment

- Publishes the 2.4.5 tree to PyPI and npm. The 2.4.5 commit landed after
  the 2.4.5 PyPI upload, so both registries were one commit behind main.
  No behavioural change beyond 2.4.5 itself.

## 2.4.5 — Opt-in Linux privilege-separated check execution

### Security

- Add `PLAN_AUDITOR_CHECK_ISOLATION=required` with explicit non-root
  `PLAN_AUDITOR_CHECK_UID` / `PLAN_AUDITOR_CHECK_GID`: root-run Linux
  supervisors execute project-controlled checks under the named UID/GID with
  supplementary groups dropped, while the trusted process retains HMAC signing.
- Require root-owned protected control state, trusted workspace ancestry,
  root-owned private HMAC key material and non-writable key directories.
  Missing/invalid isolation configuration fails closed.
- Restrict the child environment to a small, documented allowlist, excluding
  HMAC credentials, unrelated API tokens, `HOME`, `PYTHONPATH` and SSH sockets.
- Require real root-run Linux CI regression tests proving a child cannot read
  either a root-owned `0600` key file or `.plan-auditor` control state.
- Document required host configuration. This is a Linux UID permission boundary,
  **not** a cross-platform container/VM, network or kernel sandbox; default
  same-user mode continues to have its documented limits.

## 2.4.4 — HMAC check subprocess boundary

### Security

- Do not inherit `PLAN_AUDITOR_HMAC_KEY` or `PLAN_AUDITOR_HMAC_KEY_FILE`
  into project-controlled behavioral-check subprocesses. The supervisor
  retains these credentials to authenticate the resulting audit evidence.
- Add regression tests for both credential variables, benign environment
  preservation, parent environment preservation, and the public `run_check`
  path.
- Clarify that environment sanitisation is defense in depth, **not** OS
  sandboxing: an untrusted child running as the supervisor's user can still
  open any HMAC key file that user can read. Deliberately hostile agents need
  a separately isolated, keyless check-execution identity/container.

### Documentation

- **README reduced from 362 to 248 lines with no surface lost.** The previous
  release traded a line target for coverage and stopped at 356, on the reasoning
  that the layer table, command tables and artifact list were the coverage gap.
  That was right about the priority and wrong about the arithmetic: the reduction
  had not been attempted. Detail now lives on the docs site and the README keeps a
  scannable map plus links. Measured against the same 66-surface checklist derived
  from the code, **0 surfaces are undocumented**: 37 still appear in the README and
  29 moved to a named docs page.
  - The L0-L14 layer table became a five-row band map. It still names all fifteen
    layers, and the two facts that carry the design are now stated in the prose
    rather than buried in a row: **L10 (`scripts/audit_check.py`) is the only
    component that can mark a step `verified`** and **L13 (`gate.py`) is the only
    one that emits a final `PASS`/`FAIL`/`UNKNOWN`**. Per-layer detail was already
    in `docs/architecture.md`.
  - The fourteen workspace artifacts moved to a new **`docs/workspace-artifacts.md`**,
    which also records what is *not* written and why the files are separated
    (append-only evidence, host-owned input separate from agent-owned state, and a
    stale verdict being detectable). The README still says the tool writes under
    `.plan-auditor/` and links the page.
  - The full command table was already in `docs/cli.md`; the README now names the
    four entry points and the five check types, and `docs/cli.md` gained an explicit
    `0`/`1`/`2`/`3` exit-code legend so the codes have one canonical home.
  - `## Reference` was folded into `## Documentation` rather than kept as a second
    index. The heading name is unchanged on purpose: a test splits the README on it.
  - The `## Use it in CI` yaml block became one prose line pointing at
    `docs/integrations.md`.
  - The quick start keeps the structure `tests/test_readme_quickstart.py` requires:
    exactly two JSON blocks, one console block, and the same four commands. Both
    plan files and the transcript were compressed using the `...` elision the test
    already tolerates. **The `request_sha256` changed** because the documented
    `task` string was shortened, and it was re-derived by running the walkthrough,
    not computed: `d39e577eb0577d8c0c81231fdd7fc559d1c6045ecc5e5bd3a00e7e8f2f49197b`.
  - `docs/index.md` now links `workspace-artifacts.md` and `release-status.md`,
    which it did not, so the docs home is a real index rather than a partial one.

- **`docs/check_readme_size.py` guards against re-inflation.** It fails when
  `README.md` exceeds a recorded line and word budget, **and** when any single
  `## ` section exceeds its own budget, so one section cannot quietly absorb the
  whole allowance. `docs/readme_size_baseline.json` holds the recorded budget
  (248 lines, 1490 words) and `--update` re-records it, printing a warning when a
  budget is raised rather than lowered. Verified by mutation: appending twelve
  invented bullets to `Honest limits` exits 1 naming that section, and a four-line
  prose expansion of `Documentation` exits 1 naming lines, words and that section.
  **It is not wired into CI by this change** — adding the job means editing
  `.github/workflows/`, which is outside this work's file ownership. Until it is
  wired, the guard only runs when invoked by hand.

- The `2.4.3` attestation facts were re-measured rather than assumed: the PyPI
  per-file provenance endpoint returns `200` for both the wheel and the sdist, and
  the npm attestations endpoint returns `404`. The README keeps the two-line
  statement naming both channels, and `test_readme_states_the_npm_attestation_gap`
  still passes against it.

### Fixed

- **Supply-chain claims are now measured, scoped and separated by mechanism.** The three
  things that get blurred into "attested" are now named separately wherever they appear
  in `README.md`, `SECURITY.md` and `docs/release-status.md`:
  1. a **digest** (`dist.integrity`, `digests.sha256`) proves the bytes match what was
     published and says nothing about the build;
  2. npm's **`dist.signatures`** is a registry *transport* signature over the packument,
     present for every package whether or not it was built in CI, and is never build
     provenance;
  3. a **build attestation** (Sigstore/in-toto on npm, PEP 740 on PyPI) is the only one of
     the three that names a workflow, repository and commit.
- **The current version was stale at `2.4.2` in the release-status claims** while `2.4.3` is
  the release on both registries. Refreshed, with the npm `shasum`, integrity, file count
  and unpacked size, and the PyPI wheel and sdist SHA-256, all re-measured. The npm values
  were re-checked by running `npm pack` on `main` (`45fd5ee`): integrity reproduces exactly.
- **The PyPI integrity URL shape is called out explicitly**, because reading the wrong shape
  is how a false negative gets reported. PyPI serves attestations **per file**, so the path
  ends in `/<filename>/provenance`. `https://pypi.org/integrity/plan-auditor/2.4.3/` is not
  an endpoint and returns `404`; that `404` means "no such URL", **not** "no attestation".
  The per-file endpoint returns `200` with an in-toto v1 statement, predicate type
  `https://docs.pypi.org/attestations/publish/v1`, publisher
  `kind=GitHub, repository=Furox-Art/plan-auditor, workflow=release.yml, environment=pypi`,
  whose subject digest equals the SHA-256 PyPI serves for the file.
- **The condition for npm provenance is stated as pending**, with the four facts it needs:
  a trusted publisher on npmjs.com for owner `Furox-Art`, package `plan-auditor`, workflow
  filename `npm-publish.yml`, and the environment the publish job declares. Nothing in this
  repository needs to change. Until that record exists, npm consumers verify by digest and
  the docs keep saying so.
- `SECURITY.md` gained the per-channel verification commands and the mechanism table, so a
  reader can check a claim without trusting this repository.

### Added

- **`docs/check_attestation_claims.py`** — a regression guard for supply-chain claims, with
  its own negative control. It rejects any attestation claim that names no channel, that
  states no definite status, that presents `dist.signatures` as provenance, or that calls a
  stale version current. Run it three ways:

  ```bash
  python docs/check_attestation_claims.py             # scan the docs
  python docs/check_attestation_claims.py --online    # also re-measure both registries
  python docs/check_attestation_claims.py --self-test # negative control
  ```

  The negative control feeds the guard five deliberately false claims and fails unless all
  five are rejected, plus one correct claim it must accept and two same-word-different-meaning
  cases (`docs/benchmark.md` measurement provenance, `docs/formal-planning.md` source
  provenance) it must not flag. A guard that cannot be shown to reject a known lie is not a
  guard, so `--self-test` is part of the deliverable rather than a nicety.

  It is not wired into CI, because this change set does not touch workflows. Adding one step
  to `.github/workflows/plan-audit.yml` that runs
  `python docs/check_attestation_claims.py --self-test && python docs/check_attestation_claims.py`
  would close that; until then it runs on demand.

### Not claimed

- No security claim is weakened anywhere. npm is still described as digest-only, and the
  PyPI attestation is still described as present, because that is what the registries
  return.

## v2.4.3 - 2026-10-04

A documentation release. The README restructure and the three corrections below
land on PyPI's project page for the first time: `2.4.2`'s `long_description` is
the old 499-line README and still carries the "so it cannot drift from reality"
claim that this release removes. PyPI serves `description` per release, so only
a new release can change it.

**No behaviour change in `supervisor/`, in the deterministic core, or in the npm
launcher.** Verified against the published artifacts, not the working tree:
`supervisor/` has no commit since `311f4dc`, and the `index.js` and
`bin/plan-auditor.js` inside the PyPI `2.4.2` wheel are byte-identical to those
on `main`.

Two packaging changes do reach users. Both are already live on npm at `2.4.2`,
which was published at 16:16:46Z -- after #29 landed at 16:14:02Z -- so this is
the first release in which they reach PyPI:

- **The wheel's embedded `package.json` now declares `engines.node >=22.14.0`.**
  The `2.4.2` wheel says `>=18`, because it was uploaded 2026-10-02T23:06:40Z and
  therefore predates #27. Anyone copying the bundled launcher out of this wheel
  onto Node 18 or 20 now gets npm's engine warning.
- **The sdist and npm tarball carry `bin/prepublish_gate.js`** in place of the
  `bin/check_tarball_contents.js` and `bin/verify_installed_launcher.js` it
  replaces. Both old scripts only ran under `prepublishOnly`; so does the new
  one. Installed behaviour is unchanged -- what a publisher executes differs.


- **Three false claims in the README and quickstart are corrected.**
  - The quick-start transcript documented `request_sha256`
    `7b347f48...0db55f`. The CLI has never printed that value: `request_contract.py`
    stamps `plan_contract_sha256s` into the request before hashing, so the printed
    digest is not a hash of the source file. Running the documented walkthrough in
    a clean virtualenv yields `d7d47e409fc1c53b9830346740bac2a20e716aefc71e7396ad3db0ebbdd837f2`.
    Fixed in `README.md` and `docs/quickstart.md`. The value was unaffected by
    reformatting the JSON, because the digest is taken over the parsed contract
    rather than the file bytes.
  - The README claimed the transcript "cannot drift from reality" because
    `tests/test_readme_quickstart.py` executes it. It could. `_mask()` rewrites
    every 64-hex string to `<sha256>` and the transcript check is a subset test, so
    substituting `dead0000...` for the real digest left the suite green: measured
    at 389 passed, 0 failed. The claim is corrected and two new tests close the gap
    (see below).
  - The README and `CONTRIBUTING.md` both described `examples/fib` as shipping a
    "deliberately broken variant". It does not; the directory holds four files, none
    of them broken. `docs/benchmark.md` is where you break it yourself, and says so.

- **`tests/test_readme_quickstart.py` can now fail on the two ways it used to
  pass.** Proven by mutation against this commit.
  - `test_readme_quickstart_hashes_are_not_normalised_away` compares the documented
    digests against the *unmasked* real output, so a fabricated hash is rejected.
    Replacing `request_sha256` with `dead0000...`: **389 passed / 0 failed before,
    1 failed after**.
  - `test_readme_quickstart_json_keys_match_the_real_output` compares the JSON key
    sequence at each indentation level and only tolerates a shorter sequence where
    the document actually used a `...` marker. Dropping `deterministic_core` from
    the `audit` block, which had no elision, is now a failure. This check caught a
    real omission introduced while compressing this very README.
  - A third mutation, inserting a fabricated `plan_hash`, fails both the original
    subset test and the new hash test.

- **The README now explains the repository instead of only the happy path.**
  Measured against a 60-surface checklist drawn from the code, coverage goes from
  14/60 to 60/60. Added: the L0-L14 layer table with the two layers that can decide
  a verdict; all 11 command groups and their 17 nested actions; the other three
  console scripts including `plan-auditor-formal`'s `verify`/`export-pddl`/
  `make-check`; the core's `status`/`snapshot`/`rollback` modes; the `regex` check
  type and the rule that `regex` and `file_exists` are non-behavioural; profiles,
  run modes and the four LLM tiers; every file written under `.plan-auditor/`;
  `hooks/gate_hook.py` as the single authoritative gate with no per-host adapter
  files; exit codes including `3` for `UNKNOWN`; and
  `references/plan-format.md`.
  - Two checklist items from the audit were wrong and are documented as the code
    actually is: the tiers are `NO_LLM`/`SMALL_LOCAL`/`STRONG_LOCAL`/`REMOTE`
    (four, not "T1/T2/T3"), and there are no six hook adapters — `hooks/` contains
    `gate_hook.py` and its README, and the per-host wiring patterns are documented
    in `docs/integrations.md`.

- **The 53-line release-status block moved to `docs/release-status.md`** and is in
  the mkdocs navigation. Almost all of it describes one version number and would be
  wrong at the next release. The README keeps two lines, and keeps them honest
  rather than dropping the substance: `2.4.2` is current on both registries, npm
  has no provenance attestation and returns `404` for one, and PyPI publishes with a
  PEP 740 attestation. `test_readme_states_the_npm_attestation_gap` still passes
  against the shortened text, so the move did not cost the supply-chain disclosure.

- **Sections that GitHub or the docs already render are gone from the README:**
  the inline `Troubleshooting` block (a 158-line per-error guide lives in
  `docs/quickstart.md`), the standalone `npm` section, `Project links`, and
  `License`. README length falls from 499 to 356 lines.

- **Two doc tests were updated because they pinned text that moved, not because
  they were inconvenient.** `test_readme_adoption_region_covers_the_essentials`
  used `## Troubleshooting` as its region sentinel; the sentinel is now
  `## Documentation`, and the ordering assertions it exists to protect are
  unchanged. `test_doc_transcripts.py` no longer requires the README to carry a
  failing run, but now also requires the README to link the page that does, and
  that page to still document the most common failure.

- **A new test keeps the deleted troubleshooting reachable.**
  `test_readme_points_at_the_full_troubleshooting_page` fails if the README stops
  linking `docs/quickstart.md`, or if that page stops documenting
  `"request contract is not activated"`.

- **A successful npm publish is no longer reported as a failed one.** Run
  37136117550 published `plan-auditor@2.4.2` and then failed its own
  verification step one second later with `ERROR: npm reports 'nothing',
  expected 2.4.2`. `npm publish` returns when the registry's *write* path accepts
  the upload, while clients read from a CDN that converges asynchronously; the
  run's own timestamps show the window, with the probe at 16:15:10Z against a
  registry `time["2.4.2"]` of 16:16:46Z. The verification step now polls with a
  growing backoff over a bounded budget — 12 attempts, ~200s of waiting, first
  match wins — and a version that never appears still fails closed with a
  `::warning::` explaining what to check. Both directions are covered by
  `tests/test_npm_registry_visibility.py`.
- **The poll queries the registry over HTTP instead of `npm view`.** `npm view`'s
  stdout is not a stable contract, its on-disk HTTP cache can answer from state
  staler than the registry, and it inherits `npm_config_*` and `NODE_AUTH_TOKEN`
  from the environment. `GET /<package>/<version>` is exactly what an
  independent reader requests, with no cache in between.
- **Documentation now matches the registries.** `README.md`, `SECURITY.md` and
  `docs/index.md`, `docs/quickstart.md`, `docs/integrations.md` no longer say npm
  is unpublished or that the published builds are behind `main`. `2.4.2` is on
  both registries; `2.4.0` and `2.4.1` carried the defects and `2.4.2` is the
  fixed release.
- **The attestation story is stated per registry, from the registries themselves.**
  PyPI `2.4.2` carries a PEP 740 provenance attestation. npm `2.4.2` does **not**:
  the attestations endpoint returns `404` and the packument has no `provenance`
  field, because it was published in token mode, which cannot mint one. The npm
  `dist.signatures` block is npm's own signature over the packument and is not
  described as provenance.
- **The npm badge is retained** only after confirming the registry's `latest`
  (`2.4.2`) matches PyPI's version (`2.4.2`).

## v2.4.2 - 2026-10-03

- **npm publishing is restored, and `2.4.2` exists because the published `2.4.1`
  npm build is broken.** Verified against the registry tarball, not against the
  repository: `plan-auditor@2.4.1` ships an `index.js` that passes
  `cwd: __dirname` to `spawn`, so `npx plan-auditor validate .` from a
  workspace directory resolves `.` against the *installed package directory* and
  reports `plan yok: .../node_modules/plan-auditor/.plan-auditor/plan.json`. The
  launcher starts and an absolute workspace path works, so the failure is silent
  and looks authoritative — it audits the wrong tree. `2.4.1` cannot be
  republished because npm versions are immutable, hence the patch bump.
- **The launcher now runs the CLI in the caller's working directory.** `index.js`
  keeps `process.cwd()` and prepends the package directory to `PYTHONPATH`
  instead, so the bundled `supervisor` package stays importable without changing
  what a relative workspace path means.
- **`npm publish` runs again.** The previous commit replaced the publish step
  with `echo "npm publishing is disabled" && exit 0`, so the workflow reported
  success while publishing nothing. Publishing is back, gated on the version not
  already existing on the registry, and selectable between OIDC trusted
  publishing and an `NPM_TOKEN` fallback that must be requested explicitly.
  Correction: `2.4.2` itself was published in **token mode** — the run log
  records `selected publish mode: token` — so it carries **no** provenance
  attestation. The attestation endpoint for `plan-auditor@2.4.2` returns `404`
  and the packument has no `provenance` field. Only PyPI publishes with
  attestation, via trusted publishing.
- **The publish path proves the artifact works before uploading it.** The gate
  packs the tarball, installs it into a throwaway directory, and runs the
  *installed* `bin/plan-auditor.js` from an unrelated working directory against a
  throwaway workspace. The `2.4.0` syntax error and the `2.4.1` wrong-directory
  bug both fail that check.
- **npm and PyPI now share one release trigger.** Touching
  `.github/pypi-release-trigger` on `main` publishes the same version to both
  registries, so the two cannot drift apart.

### OSS visibility and onboarding (shipped in `2.4.2`)

Documentation and project-metadata work only. No behaviour in the supervisor, the
deterministic core or the npm launcher changed. This work was merged before the
`2.4.2` release commit, so it is part of `2.4.2` rather than still pending.

- **The README now states the real release status instead of implying parity.** The
  published PyPI `2.4.1` was built 2026-09-29 and npm `2.4.1` 2026-10-01, from
  different commits, and neither is byte-identical to `main`. The README carries a
  table of what each published build actually contains, and says plainly which
  surface to use for the verified quick start. A maintainer note marks the section
  for deletion in the commit that bumps the version.
- **The "ships with the package" claim in `docs/benchmark.md` was false and is now
  scoped.** The PyPI *wheel* contains only the `supervisor` and `scripts` packages;
  `examples/fib` ships in the repository and in the *sdist*. Verified against the
  published `plan_auditor-2.4.1-py3-none-any.whl`.
- **`docs/benchmark.md` gained a provenance table.** Every remaining quality claim
  is tied to the exact command that produces it, plus the tool, the commit the text
  describes and where the live value lives. The coverage figure for any commit is
  deliberately not copied into the page, because a transcribed number goes stale;
  the command and the workflow comment are the only places it appears. No
  adoption, download or usage figure is printed anywhere, and telemetry is not
  collected.
- **The skill path now says where the files come from.** The PyPI wheel ships no
  `SKILL.md`, `references/` or `hooks/`, so `pipx install plan-auditor` alone
  cannot use the Agent Skill path. The README and `docs/integrations.md` now give a
  concrete `git clone` plus copy command instead of saying "copy the repository".
- **`docs/quickstart.md` no longer overstates its own verification.** It claimed
  "everything on this page is executed by `tests/test_readme_quickstart.py`"; that
  test parses the README's quick-start section only. The page now names the three
  tests that actually check it and their separate responsibilities.
- **The `2.4.0` launcher troubleshooting entry was split by surface.** It conflated
  the npm launcher bug with the pip console script; npm `2.4.0` is named as the
  broken build and the fix is given per surface.
- **Interpreter requirement is documented where it bites.** The examples invoke
  `python`; the note explains what to do on a system that only ships `python3`,
  and that the npm launcher already picks `python3` off Windows.
- **README links are absolute and correct on every surface.** Repository-relative
  links are dead on the PyPI project page, which renders this same file as the
  package description. Every `docs/`, `SKILL.md`, `CHANGELOG.md`, `SECURITY.md`,
  `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CITATION.cff` and `LICENSE` link is now
  absolute, and each target was checked over HTTP.
- **A documentation URL is stated, and so is the reason there is no site yet.**
  `docs/index.md` is the canonical entry point. `mkdocs.yml` is configured but no
  GitHub Pages workflow exists, so the README no longer promises a rendered site
  and instead gives the two-command local build with the `mkdocs-material`
  dependency named. The old pointer to `CONTRIBUTING.md` for `mkdocs serve` was
  false, since that file did not mention mkdocs at all.
- **"15 supervision layers" is now sourced.** The README attributes the count to
  the L0-L14 table in `docs/architecture.md` instead of stating it bare.
- **A project-status section was added** without any download, star or user
  figure: pre-1.0, single maintainer, no external contributors yet, no measured
  comparison against other tools, and the note that human-readable output is
  Turkish with no locale switch yet.
- **Governance files rewritten.** `SECURITY.md` gained a supported-versions table,
  the private advisory route, a response target and an explicit statement that
  there is no PGP key. `CODE_OF_CONDUCT.md` moved enforcement off the public
  issue tracker, which would have exposed reporters, onto a private address, and
  its Contact section now matches what Contributor Covenant 2.1 requires.
- **`CONTRIBUTING.md` documents the workflow the code actually implements** — the
  real test and coverage commands, the seal and trust chain, exit codes, the
  `CHECK_TYPES` extension path, and the release procedure including the reason the
  two registries diverged.
- **Issue and pull-request templates added**, plus a documentation URL in
  `CITATION.cff` and repository `topics`/`description` corrected to match what the
  project is.
- **`mkdocs.yml`** gained `repo_name`, `edit_uri` so every page has an "edit on
  GitHub" link, and social links for the repository, PyPI, npm and the citation
  file. Navigation is unchanged and still covers every page.

#### Re-verified against `main` after #24

- **The README's release-status text was corrected against the merged code rather
  than the previous `main`.** The wheel now force-includes the Agent Skill assets
  under `plan_auditor_skill/`, so the earlier claim that a `pip` install cannot
  supply `SKILL.md`, `references/` or `hooks/` was true of the published `2.4.1`
  wheel and false of anything built from `main`. The README and
  `docs/integrations.md` now document both routes — a checkout, or the installed
  `plan_auditor_skill/` directory — with a command that prints its location, and
  the claim is scoped to the already-published build. `docs/` and `examples/` are
  still not in the wheel, which is stated as such.
- **The npm surface was re-checked against the merged launcher, not the old one.**
  `index.js` now spawns the CLI with the caller's working directory and puts the
  package directory on `PYTHONPATH`. The published npm `2.4.1` still resolves a
  bare `.` against the installed package and can audit the wrong tree while
  looking authoritative, so the README and `docs/quickstart.md` say so, give the
  absolute-path workaround, and stop implying `npx` is unconditionally CI-safe.
  Exit-code propagation, the `bin` field and the `python`/`python3` selection are
  unchanged.
- **The coverage command in the provenance table was stale and is fixed.** It named
  `--cov=supervisor --cov=scripts --cov-branch`, which measured the checkout. The
  merged `pyproject.toml` reads `branch`, `source_pkgs` and `fail_under` from
  `[tool.coverage.*]`, and `conftest.py` pins the suite to the installed
  distribution, so the documented command is now
  `python -m pytest tests/ -q --cov --cov-report=term-missing`.
- **"The mkdocs step is not part of CI" is no longer true** and was removed.
  `docs (mkdocs --strict)` is a required check, pinned to `mkdocs==1.6.1` and
  `mkdocs-material==9.6.14`; the page now names those pins and adds
  `.github/scripts/check_dist_assets.py` to the reproduce list.
- **`CONTRIBUTING.md` documents the gates that now exist**: `ruff` and `mypy`
  against ratchet baselines that refuse to record a higher count,
  `version-lockstep`, `workflow-syntax`, `build (wheel + sdist)` with a
  `twine check --strict`, `npm-launcher`, and `wheel-cli-smoke` on three
  platforms. The release section was rewritten: OIDC trusted publishing only, the
  GitHub release gated on the version-existence check, an npm `verify` job and an
  already-published gate, and `main` protected by a ruleset with no bypass actors.
  The local setup changed from `pip install -e .` to a non-editable install,
  because `conftest.py` resolves the runtime packages from site-packages and fails
  loudly if they are absent.

## The two published `2.4.1` builds are not the same artifact

Recorded here so nobody has to rediscover it: the same version number was
published to two registries from two different commits.

| Build | Published | Notes |
|---|---|---|
| PyPI `2.4.1` | 2026-09-29 | Built before the documentation and packaging rewrite. 14 keywords; its sdist omits `index.js`, `bin/`, `mkdocs.yml`, `SECURITY.md`, `CITATION.cff`, `CODE_OF_CONDUCT.md` and `package.json`; its project page serves the previous README. |
| npm `2.4.1` | 2026-10-01 | Built from the documentation rewrite; carries the `files` allowlist, the repaired launcher and the current README. |

`pyproject.toml` was left at `2.4.1` and the release workflow skips a version
that already exists on PyPI, so the metadata on `main` cannot be published without
a version bump. That part is unchanged by this entry.

The other half has been fixed since, by #24: the npm workflow now runs a `verify`
job — the launcher tests and the packed-tarball check — before publishing, and
refuses a version already on the registry, so the absence of any gate that let
`2.4.0` ship a syntax error is no longer the state of the tree. `main` is also
now protected by a ruleset with no bypass actors, so none of the required checks
can be skipped by pushing to `main`.

**Still outstanding:** the version bump itself. Until `2.4.2` is published to both
registries, a `pip` user keeps seeing the pre-rewrite README on the project page.

## v2.4.1 — PyPI 2026-09-29, npm 2026-10-01

### Published to both registries

- Metadata-only patch release: improved PyPI discovery keywords, classifiers, description, documentation links, and synchronized package version metadata.

### Published to npm only (built from the documentation rewrite)

#### README rebuilt around a verified quick start

- **README rebuilt around a verified quick start:** explicit problem/solution framing, "who it is for", `pipx` and `pip` install paths, a five-minute walkthrough, Agent Skill invocation table, a `plan-auditor doctor` troubleshooting section, accurate CI/PyPI/npm/license badges, and a stated list of honest limits.
- **Removed an inaccurate Python API example.** The previous README showed `from plan_auditor import AuditContract`; no such module exists in the distribution, which ships `supervisor` and `scripts`. The README now documents the real CLI only.
- **Quick start transcript is now machine-verified.** `tests/test_readme_quickstart.py` parses the documented JSON files and commands out of `README.md`, executes them through the installed CLI in a temporary workspace, and asserts every documented output line is real. The old transcript contained a `plan verify` block with fields that were never emitted.
- **Documentation site is coherent and strict-build clean.** Added `docs/index.md` and `docs/cli.md`, rewrote `docs/quickstart.md` with a full troubleshooting guide, added a working `examples/fib/request-source.json` so the shipped example passes the supervisor gate, and repaired `mkdocs.yml` navigation, which referenced a non-existent `index.md` and omitted four existing pages. `mkdocs build --strict` now exits 0.
- **`docs/benchmark.md` no longer contains fabricated comparative numbers.** It previously claimed results from "100 coding tasks" and detection rates for unnamed alternatives that no harness in this repository ever produced. It is replaced with a reproducible in-repo demo, the commands that back each remaining claim, and an explicit table of what is not measured.
- **Deterministic documentation and packaging checks.** New `tests/test_docs_metadata.py` verifies mkdocs navigation targets exist and cover every page, relative links resolve, README badges reference real workflows, no unverified adoption or trust-badge claims are present, every documented `plan-auditor` invocation is in the parser surface, and `pyproject.toml`/`package.json`/`SKILL.md`/`CITATION.cff` versions, classifiers, keywords, URLs, and npm launcher wiring agree with what ships.
- **`pyproject.toml` metadata completed:** broader keyword set, audience/topic/platform/typing classifiers, and `project.urls` entries for Security, Contributing, and Citation. `Development Status` and license metadata left unchanged because the published version is unchanged.
- **`package.json` aligned with the real CLI.** `npm test` was `echo "Error: no test specified" && exit 1`; it now syntax-checks the launcher. Added an explicit `files` allowlist so the published tarball no longer ships the entire working tree (the previous package included local virtual environments and build output). Version bumped to `2.4.1` to match the Python distribution.
- **`index.js` launcher repaired.** It contained a syntax error (`(code) =;`), so the published npm launcher could not run at all. It now forwards arguments to the Python CLI and propagates the child exit code. `files` ships everything the launcher needs at runtime (`supervisor`, `scripts`, `hooks`, `references`).
- **Housekeeping:** `.gitignore` now excludes `.venv/`, `venv/`, `.tmp-site/`, `site/`, and `node_modules/`.
- **Removed the broken PyPI downloads badge.** `img.shields.io/pypi/dm/plan-auditor`
  answers HTTP 200 while rendering `downloads: inaccessible`, because shields.io
  scrapes a third-party download API that is rate-limited or down. The README now
  links the PyPI and npm project pages instead, which always answer 200 and always
  carry the real numbers. No count is hardcoded. `tests/test_docs_metadata.py` now
  fails if a `img.shields.io/pypi/d...` badge or a hand-copied download count
  reappears anywhere in the docs.

#### npm launcher exit codes and transcript fidelity

- **Both npm entry points now propagate the verifier's exit code.** The fix was
  initially placed only in `index.js`, but `package.json` maps the `plan-auditor`
  bin to `bin/plan-auditor.js` — the file `npx plan-auditor` actually executes —
  and that file discarded the child's result entirely. Verified: `node
  bin/plan-auditor.js run <failing plan>` returned `0` while `index.js` returned
  `1`. `index.js` now exposes `runPythonAndPropagate()`, which attaches the
  `close` and `error` handlers and mirrors the code, and `bin/plan-auditor.js`
  calls it. Exit codes are `1` for a failed step, `2` for a blocked audit, `0` for
  a proven workspace, and nonzero if Python cannot be started.
- **`tests/test_npm_launcher.py` covers every entry point and the real package.**
  Every exit-code assertion is parameterised over `bin/plan-auditor.js` and
  `index.js`, the launcher's code is compared against the underlying CLI's, and the
  failing/passing/blocked checks are repeated against the packed npm tarball so a
  fix that works only in the working tree fails the suite. All of these were
  confirmed to fail against the pre-fix `bin` (6 failures) and pass after.
- `test_docs_metadata.py` and `test_doc_transcripts.py` now check that the `bin`
  field resolves to a launcher that propagates rather than a bare spawn, and that
  documented launcher commands reference a file that exists.
- **Verbatim transcripts.** The README and `docs/quickstart.md`/`docs/cli.md` failure transcripts previously showed a single collapsed `çıktı:` line while the tool actually prints a `|`-joined multi-line traceback. Both blocks now reproduce the real output line for line and state that nothing is elided.
- **Removed a fabricated transcript line from `docs/benchmark.md`:** it showed
  `çıktı: AssertionError` where the tool emits a full traceback. Replaced with
  verbatim output, plus the equivalent launcher invocation and its exit code.
- **Transcripts are now stable across the CI matrix.** Two platform differences
  had made the documented failure output wrong somewhere: the core joins a
  captured traceback into one physical line separated by `" | "` (a Windows
  carriage return before each separator makes a text-mode reader render it as
  several lines), and Python 3.11+ adds the offending source line and a caret to
  tracebacks. The attempt transcripts in the README, `docs/quickstart.md` and
  `docs/cli.md` now use a stderr-free sentinel check (`sys.exit(3)`) so the
  rendered output is byte-identical on every Python version and platform, with a
  note explaining what a stderr-bearing check adds.
- `tests/test_doc_transcripts.py` reads raw bytes and normalises `\r` itself
  instead of relying on text-mode universal newlines, and rejects any documented
  traceback that pins a version-specific frame.
- **`.npmignore` added and `package.json` tightened:** `__pycache__` directories were still being packed despite the `files` allowlist, because the allowlist re-includes whole directories. Added `!**/__pycache__` and `!**/*.py[cod]` negation patterns and a minimal `.npmignore`. `npm pack --dry-run` now reports 59 entries / ~134 KB with zero `__pycache__`, `.venv`, or `site-packages` paths, down from 18502 entries / 29.1 MB.

## v2.4.0 — 2026-09-06

- **Deterministic automatic formalization:** `plan-auditor-formalize compile` converts structured Plan Auditor requirements, coverage, dependencies, named outputs, `requires_outputs`, and deterministic checks into a conservative grounded STRIPS contract without asking an LLM to invent authoritative symbolic semantics.
- **Independent formalization proof:** generated contracts carry a `formalization-source:<SHA256>` marker and are independently recompiled from the current plan; stale, weakened, omitted, or manually edited generated contracts are rejected even if their embedded contract SHA is recomputed.
- **Dataflow-bound symbolic state:** generated actions prove step completion, named-output availability, and canonical `requirement-satisfied:<REQ-ID>` goals; downstream `requires_outputs` become symbolic preconditions while the existing dependency DAG remains independently enforced.
- **Safe generated/manual split:** automatic formalization refuses to overwrite reviewed manual formal contracts and refuses to mutate already sealed plans. Domain semantics that cannot be derived mechanically remain explicit/manual rather than guessed.
- **New installed CLI:** adds `plan-auditor-formalize compile|verify`; package and skill identity advance to stable `2.4.0`.
- **Regression coverage:** tests exercise exact recompilation, source-staleness detection, goal weakening, dropped output preconditions, fake initial requirement goals, idempotence, sealed-plan mutation refusal, and manual-contract preservation.

## v2.3.0 — 2026-09-06

- **Sealed classical planning:** non-trivial multi-step plans can embed one sealed `formal_planning` contract with explicit initial facts, final goals, one grounded STRIPS-style action per Plan Auditor step, symbolic preconditions, add effects and delete effects.
- **Native LLM-free reachability:** monotonic contracts use deterministic forward reasoning while delete-effect contracts use bounded state-space search. Exhausting the configured state budget returns UNKNOWN instead of manufacturing PASS.
- **PDDL / Fast Downward cross-check:** the same normalized contract can be exported as sanitized PDDL `:strips` and optionally cross-checked with Fast Downward without making an external planner or GPU a package dependency.
- **Requirement-to-formal-goal binding:** every `must`/`should` requirement in a formalized plan must map to the canonical `requirement-satisfied:<REQ-ID>` final goal, may not be pre-satisfied in `initial_facts`, and must be produced by an action whose Plan Auditor step covers that same requirement.
- **Semantic fail-closed hardening:** missing requirement goals, non-covering producers, pre-satisfied required goals, duplicate formal anchors and effect-free formal actions are rejected before formal reachability can contribute to PASS.
- **Direct skill-name invocation:** `SKILL.md` and README now make `plan-auditor` the user-facing invocation; users do not need to hand-author plan JSON, STRIPS/PDDL contracts, seal metadata or evidence files for the normal skill workflow.
- **Regression coverage:** dedicated formal-planning and semantic-binding tests cover reachable/unreachable contracts, delete-effect dead ends, alternate valid orderings, bounded search, PDDL sanitization, duplicate anchors, requirement omissions and formal-contract mutation.
- **Version identity:** source/package/skill version advances to `2.3.0`, so the post-v2.2.0 formal-planning and semantic-binding code is no longer distributed under the already-published `2.2.0` identity.

## v2.2.0 — 2026-09-05

- **Physical control-plane confinement:** existing `.plan-auditor`, plan, seal, request/activation and policy path components are inspected with `lstat`; symlinked parents/leaves cannot redefine the workspace trust root.
- **Policy read confinement:** `load_config` authorizes only symlink-free workspace policy directories before policy loading; a resolved external symlink target is rejected before its files are read.
- **Sealed scope freeze:** automatic monotonic strengthening remains available for extra deterministic checks/prerequisites, but new steps, requirements, tools, coverage assignments or declared outputs now require a new host-approved request generation.
- **Safe v3→v4 migration:** `plan-auditor-migrate-seal` provides a representation-only migration path for exact full-contract v3 seals. It requires authoritative request alignment and refuses any plan-scope change.
- **Seal self-consistency:** v3/v4 seals validate their contract hash and criteria count on load/save before being trusted or authenticated.
- **Streaming evidence verification:** JSONL verification, hashing and HMAC migration retain one record/chunk at a time instead of reading complete evidence/archive files into RAM.
- **PID-aware registry locking:** registry transaction locks carry PID + random token; live owners are never evicted because of age alone, and stale cleanup requires a provably dead PID plus unchanged lock identity.
- **Activation semantics:** a lone `.plan-auditor/supervisor.json`, log or cache no longer makes a plans-free workspace look like an activated failed task; request/seal/evidence/plan/integrity/registry state still prevents deletion from degrading to `NO_PLAN`.
- **Single audit freeze implementation:** the unused `workspace.audit.lock` implementation was removed; `audit.freeze.lock`/`final_audit_session` remains the sole workspace final-audit freeze path.
- **Version identity:** source/package version advances to `2.2.0`, preventing post-v2.1.0 hardening from producing a different wheel under the already-published `2.1.0` version.
- **Trust-boundary documentation:** deliberate same-OS-user interference is explicitly treated as an OS isolation problem; separate account/container/VM deployment is required when that attacker is in scope.
- **Regression coverage:** new tests cover plan/policy symlink escapes, scope expansion, config-only activation, PID-aware registry locks, streaming evidence verification and exact legacy-seal migration.

## v2.1.0 — 2026-09-05

- **Aggregate multi-plan completion:** the integrated supervisor now enumerates the default plan and every safe `.plan-auditor/plans/<name>.json` plan. Global PASS requires every active plan to PASS; a passing default plan cannot hide an unfinished named plan, and a named-only workspace is no longer misclassified as `NO_PLAN`.
- **Explicit requirement coverage:** Supervisor Mode requires explicit requirements and deterministic `covers` links from steps. Every `must`/`should` requirement must be covered; omitted user requirements, unknown coverage IDs and duplicate requirement contracts block plan approval/PASS.
- **Full-contract format-v3 seals:** seals bind task, requirements, required tools, step identity/order/title, requirement coverage, dependencies, required outputs, output contracts/checks, step checks, and the supervisor profile/mode/tier/policy fingerprint. Existing criteria may only be strengthened.
- **Authenticated seals:** external-key HMAC integrity authenticates plan seals in addition to evidence, checkpoints, registry state and the integrity marker. Seal tampering or missing/wrong key material fails closed after integrity initialization.
- **Configuration/policy downgrade prevention:** malformed supervisor configuration and configured policy files are explicit blocking errors. Profile/mode/tier and policy-file fingerprint are part of the sealed environment contract, so a post-seal downgrade is detected.
- **Evidence concurrency and rotation continuity:** evidence append/rotation uses a cross-process exclusive lock, active evidence links the latest archive tail, and failed-attempt limits are counted across archived plus active evidence instead of resetting after rotation.
- **Complete evidence verification:** `plan-auditor evidence verify` checks both active evidence and anchored archives.
- **Safe plan addressing:** named plan IDs are validated as safe basenames and cannot use lexical `..` traversal outside `.plan-auditor/plans`.
- **Canonical multi-agent ownership:** agent IDs are safe basenames and ownership paths are canonical workspace-relative paths before conflict comparison, preventing alternate spellings from evading `parallel-strict` overlap detection.
- **Transactional full-scope rollback:** default snapshots carry a manifest with file type, mode and hash; rollback restores that state and removes files introduced after the snapshot. Explicit snapshot lists remain intentionally scoped.
- **Stronger fresh-audit fingerprint:** workspace fingerprints include directories, file type and mode/executable bits in addition to contents and symlink targets.
- **Internal shell removal:** workspace/world-model and watchdog Git probes use structured argv with `shell=False`; behavioral plan checks still require explicit `shell: true` for shell interpretation.
- **Bounded verifier output:** command output is spooled/bounded instead of being captured without limit in memory; output-limit overflow fails the check.
- **Doctor fail-closed exit codes:** `doctor` recomputes a current assessment and returns nonzero on FAIL/UNKNOWN instead of hiding a failed assessment behind exit 0.
- **Authoritative hook unification:** `hooks/gate_hook.py` is the single integrated gate. `scripts/stop_gate.py` remains only as an exit-code-2 compatibility adapter and delegates to the same multi-plan full-contract assessment instead of trusting `status=verified`.
- **Three-platform packaging and release gates:** real wheels are built and installed in clean virtual environments on Ubuntu, Windows and macOS. Smoke tests exercise multi-plan discovery, DAG/output dependencies, requirement coverage, full-contract seals, external-key HMAC, integrated audit, doctor, and evidence/integrity CLI paths. PyPI publishing waits for the same three-platform wheel preflight.
- **Versioning:** development version advanced to `2.1.0` so the hardened source cannot be confused with the already-published `2.0.2` artifact.
- **Regression hardening:** dedicated failure-injection tests cover named-plan bypasses, seal-contract weakening, environment downgrade, HMAC seal tampering, invalid config/policies, path traversal, evidence races/rotation/retry history, active-log tampering, rollback cleanup, executable-bit fingerprint changes, canonical agent conflicts, missing tools and bounded verifier output.
- **Observational final audit:** a full audit fails if a verifier mutates product workspace content, type, or mode. Verification must prove pre-existing implementation state rather than creating the claimed result during the audit itself.

## v2.0.2 — 2026-09-05

- **Integrated supervisor pipeline:** new `supervisor/orchestrator.py` wires plan validation, requirements, workspace state, policies, sealing, deterministic evidence, adversarial review, completion gating, lifecycle state, and multi-agent state into one fail-closed assessment.
- **Real hook enforcement:** `hooks/gate_hook.py` no longer trusts `status=verified` or fabricated integrity flags; PASS requires a valid seal and matching fresh full-audit evidence.
- **Deterministic audit freshness:** full audits record SHA-256 fingerprints of the verification contract and workspace contents instead of relying on filesystem mtimes.
- **Cross-archive evidence anchoring:** rotations write archive anchors and L11 verifies internal JSONL hash chains and links between archives.
- **Persistent multi-agent state:** ownership and heartbeat updates are written to the shared registry; separate processes see the same state, and `parallel-strict` rejects overlapping file claims.
- **Adversarial gate integration:** high/critical L12 findings with no deterministic follow-up prevent PASS and produce UNKNOWN instead of being ignored.
- **User policy loading:** deterministic JSON/TOML policies load from configured policy directories.
- **Workspace safety:** file checks and rollback are path-confined; workspace observation is read-only and uses `shutil.which()` instead of shell redirections that could create files.
- **Daemon integration:** the background supervisor persists an integrated assessment and final gate outcome on every observation cycle.

## v1.1.0 — 2026-09-03

- **Portable skill paths:** `SKILL.md` resolves auditor scripts relative to the skill directory.
- **Hard attempt cap:** `run` refuses a step after the configured failed-attempt cap unless explicitly forced.
- **Multi-plan core support:** `--plan <name>` operates on `.plan-auditor/plans/<name>.json`; evidence is scoped per plan.
- **Snapshot / rollback:** snapshot and rollback support were introduced and recorded in evidence.
- **Evidence rotation:** large evidence logs rotate into `.plan-auditor/archive/`.

## v1.0.0 — 2026-09-03

- Initial strict plan + independent auditor Agent Skill.
- Machine-checkable `verify` checks (`run`, `exec`, `file_exists`, `regex`, `pytest`).
- Deterministic fresh execution, append-only SHA-256 evidence, tamper detection, and full-audit final gate.