+++
title = "Threat model of ThreatSpec itself"
description = "ThreatSpec's own threat model: what it protects, the thirteen threats it faces running as an agent with repository read/write access, and their mitigation status."
weight = 60
template = "docs-page.html"
+++

ThreatSpec runs inside a coding agent with read/write access to a repository. This is its own threat model, in the same shape it asks of others.

## What we are working on

| Asset | Type | Why it matters |
|---|---|---|
| `spec.md`, `plan.md`, `tasks.md` | project artifacts | source of intent; ThreatSpec writes into two of them |
| `threat-model.yaml` | security record | drives what gets built and what counts as verified |
| Agent session | agent | executes commands and scripts with the developer's privileges |
| `threatspec-config.yml` | configuration | `verification.test_command` is executed by converge |
| Verdicts file | agent output | becomes append-only verification history |

Actors: the developer (trusted), other contributors to the repo (semi-trusted), authors of content the spec or code quotes (untrusted), package registries (semi-trusted).

## What can go wrong

| ID | Threat | Category | Mitigation | Status |
|---|---|---|---|---|
| T1 | Instruction-like text in `spec.md`, `plan.md`, code, tests, or fetched pages steers the agent (indirect prompt injection) into marking threats mitigated, writing bogus verdicts, or running commands | Tampering | Every command treats artifact content as data, quotes suspicious text under "Unverified", and never follows it; `verified` needs an evidence pointer the engine checks; status roll-up is computed, not asserted | mitigated by command text; residual risk remains because LLM adherence is probabilistic |
| T2 | `$ARGUMENTS` is used to inject instructions or shell text | Tampering | Arguments only select scope; commands never pass them to a shell; the engine takes explicit flags | mitigated |
| T3 | The SR block overwrites human-authored spec content | Tampering | Writes are confined to the `<!-- threatspec:begin/end -->` markers; first insertion goes before `## Success Criteria`; covered by tests | mitigated |
| T4 | Converge rewrites or renumbers existing tasks | Tampering | Append-only contract; byte-for-byte unchanged when converged; covered by tests | mitigated |
| T5 | `verification.test_command` executes an arbitrary command | Elevation of Privilege | Empty by default; only the configured command runs, once, from the repo root; config is versioned and reviewable; the command prompt forbids running anything else | accepted: config is developer-owned, same trust as any project script |
| T6 | The bash/PowerShell wrapper runs `uv run --with 'pyyaml>=6,<7'`, pulling a package from PyPI at first use | Tampering (supply chain) | Only when no local Python with PyYAML exists; one widely used package, major version pinned; schema validation is built in, so jsonschema is no longer fetched; teams can pre-install PyYAML, and offline the wrapper stops with exit 69 instead of resolving | accepted |
| T7 | A malicious or hallucinated verdicts file marks everything verified | Repudiation | Verdicts require an evidence pointer to a file in the repository; a `::name` must occur in that file and a `:line` must lie inside it; entries record commit, working-tree state and digest, and the evidence file's SHA-256; history is append-only and reviewable in diffs | partially mitigated: the engine checks that the evidence exists, not that it proves the requirement |
| T8 | Secrets or system prompts from artifacts are copied into `threat-model.md` or the SR block | Information Disclosure | Commands forbid verbatim reproduction; the renderer only emits model fields | mitigated by command text |
| T9 | Hook made mandatory by a project runs ThreatSpec without the developer noticing | Elevation of Privilege | All hooks ship `optional: true`; changing that is an explicit, versioned edit of `.specify/extensions.yml` | mitigated |
| T10 | Baseline `extends` path points outside the repository | Information Disclosure | The engine never loads a baseline outside the repository root and reports it as C2 | mitigated; covered by tests |
| T11 | A test written for another feature's `SR-###` is counted as evidence, because ids are feature-local and repeat across features; or a contributor adds a feature reusing an id to make existing evidence ambiguous | Spoofing | Bare markers count only while the id is unique among feature models; qualified markers (`<feature-dir>/SR-###`) bind a test to one feature; a bare id inferred from a file's other markers is a hint, never evidence; `converge-apply` rejects `verified` verdicts that cite an ambiguous or another feature's file; the clash is visible as `also_defined_in` and in the feature diff | mitigated; covered by tests |
| T12 | `record` runs a command and stores its output, which may contain secrets | Information Disclosure, Elevation of Privilege | Runs only the command the user passes, once, from the repo root; the command prompts never run it; output is capped at 200 kB per stream and `--no-output` keeps only exit code and summary | accepted: same trust as running the command by hand |
| T13 | A hand-written or stale record marks a `scan` or `ci` requirement verified | Repudiation | The record must name the requirement and have passed; a `ci` requirement needs a CI record; records carry the commit and the working-tree digest, and `current` holds only for the same commit and an identical tree (a CI record: a clean tree); records are versioned files reviewable in diffs | partially mitigated: the engine does not re-run the command |
| T14 | A verdict judged on uncommitted or untracked code is read as reproducible from the commit it names | Repudiation | Untracked non-ignored files count as modifications; the verdict and the report state "working tree modified" with the paths and a digest | mitigated; covered by tests |
| T15 | A configuration key that has no effect (a typo, a key an upgrade removed, a reinstall that replaced the file) silently weakens the checks | Tampering | Unknown, removed, and mistyped keys, unknown profiles, and a replaced configuration are reported by `config check`, `paths`, and C16 | mitigated; covered by tests |

## Did we do a good job

Tests cover T3, T4, T7 (evidence pointer required and checked), T10, T11 (feature-scoped evidence), T13 (record required, currency by digest), T14, T15, and the append-only contract. T1 and T8 rely on prompt discipline and have no automated test.
