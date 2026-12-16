+++
title = "Workflow integration"
description = "How ThreatSpec's three commands and seven lifecycle hooks fit into the Spec Kit workflow, the companion preset and workflow, and CI integration."
weight = 30
template = "docs-page.html"
+++

ThreatSpec adds three commands to the Spec Kit lifecycle. Nothing changes until you invoke one or enable a hook.

```text
/speckit-specify                        spec.md
        ↓
/speckit-threatspec-model               threat-model.yaml + threat-model.md + SR-### block in spec.md
        ↓
/speckit-plan                           plan.md (sees the security requirements)
        ↓
/speckit-threatspec-model --from-plan   components, data flows, trust zones
        ↓
/speckit-tasks                          tasks.md (security tasks tagged [SR-###])
        ↓
/speckit-threatspec-check               gap report
        ↓
/speckit-implement                      code + tests
        ↓
/speckit-threatspec-converge            evidence-based verification, remediation tasks
        ↓
/speckit-converge                       core convergence completes the appended tasks
```

## Why two model passes

After `/speckit-specify` the model captures **what to protect**: actors, trust zones, assets, and the threats visible from user stories and requirements. After `/speckit-plan` the second pass attaches threats to **where attacks land**: components, data flows, boundary crossings, tools. Both passes are incremental; ids, statuses, decisions, and verification history survive.

## Hooks

Installed hooks are listed in `.specify/extensions.yml`. All are `optional: true` by default: the core command prints a prompt and you decide. To make one mandatory, set `optional: false` for that entry.

| Event | Command | Purpose |
|---|---|---|
| `after_specify` | model | first pass |
| `after_clarify` | model | refresh after spec changes |
| `after_plan` | model | plan pass |
| `after_tasks` | check | every SR has a task |
| `before_implement` | check | gate on CRITICAL when `enforcement: strict` |
| `after_implement` | converge | evidence-based verification |
| `before_converge` | converge | hand remediation tasks to core convergence |

ThreatSpec commands also dispatch their own hook points: `before_threatspec_model`, `after_threatspec_model`, `before_threatspec_check`, `after_threatspec_check`, `before_threatspec_converge`, `after_threatspec_converge`. Other extensions can register on them in their manifests (for example the `git` extension to auto-commit a refreshed model).

## Companion preset `threatspec-sdd`

```bash
specify preset add --dev ./spec-kit-threatspec/preset/threatspec-sdd
```

Appends one section to the core `tasks`, `analyze`, `converge`, and `checklist` commands so that `SR-###` requirements are tagged, inventoried, and offered as a checklist type. Each command keeps the core description and adds its `SR-###` part, because Spec Kit takes the description from the top layer. Without it, ThreatSpec `check` and `converge` remain the authoritative passes for security coverage.

With any preset installed, Spec Kit's own `setup-plan` and `setup-tasks` scripts read the preset manifests and need `python3` with PyYAML on the `PATH`. The uv fallback of the ThreatSpec wrappers does not cover them.

## Workflow `secure-sdd`

```bash
specify workflow add --dev ./spec-kit-threatspec/workflow/secure-sdd
specify workflow run secure-sdd -i spec="An internal assistant that answers questions from our knowledge base"
```

Runs the full cycle with review gates after the threat model, after the plan pass, and after the security check.

## CI

The deterministic checks need no agent:

```bash
.specify/extensions/threatspec/scripts/bash/threatspec.sh check --feature-dir specs/007-rag-assistant --format sarif --output threatspec.sarif
```

Upload the SARIF file with `github/codeql-action/upload-sarif` to see findings in the Security tab.

| Exit | `check` | `converge-apply` | wrapper |
|---|---|---|---|
| `0` | nothing above MEDIUM | converged | |
| `1` | HIGH (or MEDIUM with `--strict`) | not converged | |
| `2` | CRITICAL | | |
| `3` | | pending CI: only `ci` requirements wait for their CI run | |
| `69` | | | missing dependencies: no Python with PyYAML could be found or prepared |

Exit `69` (`EX_UNAVAILABLE`) never comes from a check: a host can tell "the environment is not ready" from "the check failed". Offline, the wrapper runs a preflight before the engine; with `UV_OFFLINE=1` and an empty uv cache it exits `69` and prints how to prepare the environment:

```bash
threatspec.sh doctor                                   # which runtime would run; exit 69 when none can
python3 -m pip install 'pyyaml>=6,<7'                  # or, once while online, fill uv's cache:
uv run --with 'pyyaml>=6,<7' python -c 'import yaml'
```

Schema validation is built into the engine, so a model validates the same on every machine; PyYAML is the only dependency.

The repository also ships a composite GitHub Action (`action.yml`) that runs the check, uploads SARIF under the `threatspec` category, and fails the job on HIGH/CRITICAL:

```yaml
- uses: hupe1980/spec-kit-threatspec@v0.5.0
  with:
    feature-dir: specs/007-rag-assistant
    strict: "false"          # "true" also fails on MEDIUM
    upload-sarif: "true"
    fail-on-findings: "true"
```

Check C6 (requirement without verification) is phase-aware: LOW while no task for the requirement is done, MEDIUM while implementation is in progress or converge has never run for the feature, HIGH once converge has run, the requirement's tasks are done, and it mitigates a high or critical threat but nothing verifies it. A run before the first converge therefore does not fail CI on verification alone.

## Plan pass and targeted changes

A first run and a full update send the complete model: `merge` replaces the structure lists and retires threats that are no longer present. The plan pass (`--from-plan`) and any targeted change send a patch instead:

```bash
threatspec.sh fmt                 # normalise the agent-written patch: block style, quoted text, split Given/When/Then
threatspec.sh merge --patch       # reads specs/<feature>/security/incoming-threat-model.patch.yaml
```

The patch holds only the entries that change, keyed by id, and `append:` adds list items (an acceptance scenario, a touchpoint) without restating the list. Everything it does not name stays as it is. The merge prints added, updated, removed, and retired counts per section. See [patch documents](@/docs/threat-model-format.md#patch-documents) for the rules.

A patch keeps the recorded `spec.md`/`plan.md` hashes, so a correction that only changes a technique or a touchpoint does not clear pending C9 drift. When the patch is the answer to the edit that caused the drift (the plan pass, a clarification), add `--record-sources`; the model command does this on its own for those runs.

## After a small spec edit

Every edit to `spec.md` or `plan.md` outside the managed block raises C9 and blocks convergence, because the model may no longer describe the feature. C9 names the changed sections; when only wording sections of `spec.md` changed (requirements, scenarios, success criteria, assumptions) it recommends `rehash`, otherwise the model command. When the edit changes no asset, flow, surface, or trust boundary, re-record the hashes without regenerating anything:

```bash
threatspec.sh rehash --dry-run   # which files changed
threatspec.sh rehash
```

`rehash` is an acknowledgement that the model still holds, so the check command recommends it but never runs it. `tasks.md` is not hashed; editing it never causes drift.

## Profile catalog

`threatspec.sh techniques --profiles stride,llm --format md|json` prints each profile's asset types, surfaces, techniques (element kinds, required surfaces, CWEs, mappings, suggested mitigations), and mitigation patterns. It needs no feature directory. Without `--profiles` it uses the feature model's profiles, then the configuration, then `stride`. The model command reads the catalog this way; scripts should too, instead of parsing `profiles/*.yaml`.

## Coverage tables

`threatspec.sh coverage --format md|json` prints, without an agent, every profile technique with its required surfaces and state (`threat`, `no-threat-detected`, `not-applicable`, `uncovered`, `surface-absent`) and every `SR-###` with threats, mitigations, tasks, and verification state. The check command uses it as the index for its semantic passes.

## Task linking

Task lines are `- [ ] T001 …`; the engine also accepts `- [x]` (done), `- [~]` (in progress, still open), bold ids (`**T001**`), and inserted ids with a letter suffix (`T006a`). A task counts for a requirement only when it carries the bracket tag `[SR-###]` (comma lists such as `[SR-001, SR-003]` are allowed) or is listed under `requirements[].tasks`. A prose mention like "SR-001 through SR-016" does not count, so ranges cannot produce false coverage.

## Tagging tests

Converge finds evidence by searching test sources for the requirement id. `SR-###` ids are feature-local, so write the feature-qualified marker in every security test:

```python
# 007-rag-assistant/SR-003: retrieved documents are delimited as untrusted data
@pytest.mark.sr("007-rag-assistant/SR-003")      # register the marker in pytest.ini / pyproject
def test_rag_assistant_sr_003_injected_instruction_is_ignored(): ...
```

```ts
it("007-rag-assistant/SR-003: injected instruction is ignored", () => { /* … */ });
```

Any one of these forms is enough. The qualifier is the feature directory, which `converge-scan` prints as `evidence.marker`. Identifier forms need underscores (`test_rag_assistant_sr_003`); for CamelCase test names put the marker in a comment. A bare `SR-003` stops counting once a second feature defines `SR-003`. Projects that keep planning ids out of tracked files set `evidence_markers: []`, which is also the default while git ignores `specs/`; evidence then comes from test paths named in the requirement's `[SR-###]` tasks and `requirements[].evidence`.

Test sources are the files under `verification.test_dirs`, colocated test files (`Panel.test.ts`, `auth_test.go`, `test_cli.py`; see `verification.test_patterns`), and Rust test code outside `tests/`: every item under `#[cfg(test)]` (the `mod tests { … }` block, not the rest of the file) and every out-of-line test module (`#[cfg(test)] mod tests;` makes `src/store/tests.rs` a test source). Predicates are parsed, so `cfg(all(test, unix))` counts and `cfg(not(test))` does not; a comment directly above the attribute belongs to the item. A line that only mentions an id (an example in a comment, a fixture string) in production code can carry `threatspec: ignore` to keep it out of C14. Full matching rules: [requirement id scope](@/docs/threat-model-format.md#requirement-id-scope).

## Requirements proven by a run

Some requirements are proven by running something, not by a test: a dependency audit, a fuzz campaign, mutation testing, a CI job. Give them `method: scan` or `method: ci` and record the run:

```bash
threatspec.sh record --requirement SR-005 -- cargo deny --format json check
threatspec.sh record --requirement SR-006 -- cargo mutants --in-diff changes.diff
threatspec.sh record --requirement SR-008 --ci-url https://github.com/org/repo/actions/runs/812 --result pass
```

`record` runs the command once from the repository root and writes `security/records/SR-###-<time>.json`: command, exit code, stdout and stderr (the last 200 kB each, or none with `--no-output`), the commit, the working-tree state (below), and an adapter summary. The `cargo-deny` adapter lists advisory ids and the failed checks; the `cargo-mutants` adapter reads `mutants.out/outcomes.json` and lists missed mutants. `converge-scan` lists records per requirement with `current`. A `scan` requirement is verified only by a passing, current record of it; a `ci` requirement only by a CI record (`--ci-url`), and its remediation task asks for one instead of a test. Records may hold command output; check it before committing them.

### `ci` requirements before the first push

A feature that adds a CI job cannot have a CI run of it before the push. Run the CI command locally and record it:

```bash
threatspec.sh record --requirement SR-008 -- cargo deny check      # the command the CI job runs
```

Converge then judges the requirement `pending-ci` (evidence: that record) instead of `verified`. A run in which everything else converges reports `PENDING CI` (exit `3`) and appends no task for it, so `tasks.md` can be completed before the push. A threat whose requirements are all verified or `pending-ci` stays `open` in the model but does not block, even at `block_on` severity; the report lists it under "Threats waiting only on CI". After the push, `record --ci-url <run> --result pass` and converge again; the requirement becomes `verified`. When a `ci` verdict is refused, the message names the cause: no record file, a record of another requirement, a failed run, or a command record where a CI record is needed.

## What a verdict was judged on

A verdict judges the code in the working tree, which may differ from the last commit. Every verification entry and record therefore carries:

| Field | Meaning |
|---|---|
| `commit` | short `HEAD` |
| `worktree` | `clean`, or `modified` when tracked files changed or non-ignored untracked files exist (Cargo compiles an untracked module and discovers an untracked test, so they count). Files under `specs/` and `.specify/`, and ignored files, never count. |
| `worktree_digest` | `sha256:` over the modified paths and their contents: the exact tree, reproducible |
| `evidence_sha256` | SHA-256 of the cited evidence file |

The convergence report heads with "Judged on base `54c4118`, working tree modified (3 paths, sha256:…)" and lists the paths; on a clean tree it says "Judged on `54c4118` (clean)". A command record stays `current` while the tree is identical (same commit, same digest), so a record taken on uncommitted code still proves that code. A CI record proves a pushed commit and is `current` only while the tree is clean.

A `verified` verdict must cite a file in the repository; a `::name` pointer must name something in that file (`src/verify.rs::tests::rejects_forged` checks `rejects_forged`), and a `:line` pointer must lie inside it.

## An independent judge

Run converge in a fresh session (or a separate agent given only the converge command) rather than in the one that wrote the code. An implementer's session knows what it meant to build and reads that intent into the code; a judge that only has the requirements, the acceptance scenarios, and the files finds the gaps.

## Re-running converge

`converge-apply` is idempotent on the not-converged path: a gap that already has an unchecked task in a `Security Convergence` phase is not duplicated, and no new phase is appended when there is nothing to add. Once that task is checked off but the requirement still fails verification, the next run appends a fresh task.

## Planning drift in converge

Converge's scoreboard reports "Planning drift" for `spec.md` and `plan.md` (never the code) and names the changed sections and the next step, like C9: `threatspec.sh rehash` when only wording sections changed and the edit adds nothing the model describes, otherwise the model command.

## Partial convergence runs

`converge-apply --only SR-003,SR-007` re-judges only the named requirements. Every other requirement keeps its most recent recorded verdict; no synthetic "missing" entries are written for them.

## Files written

| Command | Writes |
|---|---|
| model | `threat-model.yaml`, `threat-model.md`, `security/incoming-threat-model.yaml` or `.patch.yaml`, the marked block in `spec.md` |
| record | `security/records/SR-###-<time>.json` |
| baseline | `.specify/memory/threat-model.yaml`; with `promote` also the feature model |
| check | `security/check-report.md` (with `--persist`) |
| converge | `threat-model.yaml` (verification, status roll-up), `threat-model.md`, `security/converge-scan.json`, `security/verdicts.yaml`, `security/convergence-report.{md,json}`, appended phase in `tasks.md` |

Nothing else is touched. `plan.md` is never written; `tasks.md` is append-only.
