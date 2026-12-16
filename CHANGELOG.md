# Changelog

All notable changes to the ThreatSpec extension are documented here. The format follows Keep a Changelog; versions follow SemVer.

## [Unreleased]

## [0.5.0] - 2026-12-16

Field feedback from sixteen projects running 0.4.3. This release breaks compatibility; see "Breaking" before upgrading.

### Breaking

- `verification.scanners` is removed. Record a scanner run with `record --requirement SR-### -- <command>`. C16 reports the key if it is still in the configuration.
- `verification.evidence_markers` has no fixed default. When it is unset, it is `["SR-"]`, unless `git check-ignore specs` says the `specs/` tree is ignored; then it is `[]`, and evidence comes from test paths named in `[SR-###]` tasks and `requirements[].evidence`.
- Every threat needs an `attributes` object (schema).
- A `verified` verdict needs an evidence pointer to a file that exists in the repository. A `::name` must occur in that file and a `:line` must be within it. converge-apply stores the file's sha256 with the verdict.
- converge-apply exits 3 with status `PENDING CI` when the only open items are `ci` requirements judged `pending-ci`. Both wrappers exit 69 (EX_UNAVAILABLE) when no Python with PyYAML is found and `uv` cannot provide one.
- `jsonschema` is no longer a dependency. Schema validation is built in, covers the keywords the shipped schema uses, and a test checks it against `jsonschema` on mutated models.

### Added

- Worktree provenance: converge-scan, converge-apply, and records store the commit, whether the working tree was dirty, the changed paths (planning files under `specs/` and `.specify/` excluded), and a sha256 digest over them. The convergence report says what each verdict was judged on. A project in a subdirectory of a larger repository (a monorepo) only counts its own changes. A CI record is current only when both it and the working tree are clean.
- Verdict `pending-ci` (result `pending`) for a `method: ci` requirement whose local run passed but whose CI run has not happened yet; `record --ci-url` replaces it after the push. A threat that waits only on such requirements stays open but does not block.
- Test sources include colocated tests (`verification.test_patterns`, defaults `test_*.*`, `*_test.*`, `*.test.*`, `*.spec.*`, `*Test.*`, and similar) and Rust test code outside `tests/`, besides `test_dirs`: items under `#[cfg(test)]` (a small lexer parses `cfg` predicates and matches braces, so `#[cfg(test)] use …;` covers one line and `not(test)` never counts) and out-of-line test modules (`#[cfg(test)] mod tests;` → `src/store/tests.rs`).
- Cargo feature gating: evidence under `#![cfg(feature = "…")]`, inside a `#[cfg(feature = "…")]` item that holds the marker, or in a `required-features` test target is listed under `feature_gated`, with a note when `test_command` does not enable features. `cfg_attr` and `not(feature = …)` never gate.
- C15: a profile technique the model never evaluated, naming the ThreatSpec version that added it (MEDIUM when the model has its surface, LOW otherwise).
- C16: configuration problems, such as unknown, removed, or mistyped keys, an unknown profile, a missing baseline, `evidence_markers` while `specs/` is ignored (`specs/`, `specs/*`, and `specs/**` patterns alike), an unreadable configuration or backup, or a reinstall that reset the configuration to the template while a backup differs.
- `config check | show | restore [--dry-run]`: validates the configuration, prints it with its defaults, and restores it from the backup Spec Kit keeps on reinstall. `paths` prints `CONFIG_WARNINGS` and never stops on an unparsable model or configuration, so the command that repairs it can still start.
- C5 LOW: a requirement with `method: test` and no test task.
- The `threatspec: ignore` pragma silences C14 on a line.
- Wrapper `doctor` subcommand and `--version`.
- `stride` profile 0.4: techniques `signature-domain-confusion`, `durability-failure`, `stale-derived-state`, `output-integrity`, `unsafe-build-configuration`, and `operational-degradation`, with surfaces `derived-state`, `derived-output`, and `external-dependency`, and their mitigation patterns. Techniques carry `since`.
- The release workflow submits each release to Spec Kit's community catalog as an `[Extension]:` issue (the upstream process), using `SPEC_KIT_CATALOG_TOKEN`. `.github/scripts/community_catalog.py` prints the issue body or updates a local catalog copy.

### Changed

- The check summary and the rendered model use the computed severity (likelihood × impact) of a risk-only threat instead of `unknown`, count baseline threats separately, and mark them `(baseline)`. converge-apply's `block_on` uses the computed severity too.
- converge-apply refuses a bad record citation with its cause: not a record file, a record for another requirement, a failed run, or a command record cited for a `ci` requirement.
- "Source drift" in the convergence report is now "Planning drift (spec.md, plan.md)", names the changed sections, and says whether `rehash` is enough.
- C7 names the latest allowed expiry date.
- C14 skips test files and Rust test modules.
- Feature auto-detection skips archived features (`specs/archive/`, `specs/archived/`); an explicit `--feature-dir` still selects one.
- Patches accept `threats:` with no value or `{}` as "no entries".
- A merge that keeps a decision different from the incoming one says so in the summary.
- `init` and the first merge warn when no baseline is configured.
- The catalog entry lists its tools: Python ≥3.9 and PyYAML (required) and uv (optional).
- CI tests Python 3.9, 3.11, and 3.13 and runs the wrappers offline.

### Fixed

- The engine writes UTF-8 to stdout and stderr. On Windows a pipe, which is how agents read the engine, defaulted to the ANSI code page, and a report containing `→` or `—` raised `UnicodeEncodeError`.
- The reinstall check compares the configuration with the template regardless of line endings, so a Windows checkout no longer hides a reset configuration.

### Documentation

- README, site, and command files cover exit codes 0/1/3/69, `ci` requirements before the first push, what a verdict was judged on, planning drift, test sources, the configuration check, and troubleshooting for reinstall resets, catalog lag, C15 after an upgrade, `PENDING CI`, and Rust tests in `src/`.
- ThreatSpec's own threat model adds T14 (a verdict judged on uncommitted code) and T15 (configuration keys with no effect) and updates T5, T6, T7, and T13.

## [0.4.3] - 2026-11-30

Field feedback from a ten-feature AWS deployment.

### Fixed

- `verification.test_dirs` entries are paths from the repository root everywhere: task-named evidence and C14 now handle nested test directories (`backend/tests`), as marker search already did. C14 still skips a single-name entry at any depth (`crates/x/tests`).
- The companion preset keeps each core command's description and adds its `SR-###` part; it replaced them, so agents lost the purpose of `tasks`, `analyze`, `converge`, and `checklist`. A test pins the core descriptions.

### Documentation

- C6 is HIGH only for a requirement that mitigates a high or critical threat (README, workflow page, check command).
- Workflow page: with `evidence_markers: []`, evidence comes from test paths named in `[SR-###]` tasks and `requirements[].evidence`.
- Example README: two stride techniques are `uncovered`. Threat-model page: the T12/T13 rows render in the table again.

## [0.4.2] - 2026-11-29

Field feedback from a Rust ledger library.

### Changed

- The model command excludes build and configuration switches listed as key entities (a Cargo feature, a compile flag) itself, with the reason "build/configuration switch: modelled through the threats it enables", instead of leaving them to C8.

### Documentation

- README and the workflow page: with a preset installed, Spec Kit's `setup-plan` and `setup-tasks` scripts need `python3` with PyYAML; the uv fallback does not cover them.

## [0.4.1] - 2026-11-29

Field feedback from a `no_std` library.

### Added

- `templates/example-threat-model.yaml`: a valid model with one entry of every kind; the model command points to it for the incoming file.

### Changed

- The scaffolded `threatspec-config.yml` enables only `stride`, matching the manifest default; `llm` and `agent` are listed in a comment.
- C8 recommends `threatspec.exclusions` by name, with the entry to add, for key entities that are operations rather than data.
- The model skeleton lists `threatspec.exclusions`.
- The model report names active profiles with no surface present and suggests removing them.
- SARIF `tool.driver.version`, the preset, and the workflow carry the extension version; a test keeps every version pin in step with the manifest.

### Documentation

- Configuration: `extension add` writes `threatspec-config.yml` itself; the copy step is gone.
- README check table: C7 and C9 list their MEDIUM and LOW variants.

## [0.4.0] - 2026-11-29

Checks and evidence from the same field feedback.

### Added

- `record --requirement SR-### -- <command>` runs a command once and stores exit code, output, commit, and an adapter summary under `security/records/`; `--ci-url <url> --result pass|fail` records a CI run. Adapters: `cargo-deny` (advisory ids, failed checks) and `cargo-mutants` (counts and missed mutants from `outcomes.json`). `converge-scan` lists records per requirement and whether each is current. (TS-30)
- `requirements[].method` (`test`, `scan`, `ci`, `review`, `manual`): a `scan` or `ci` requirement is verified only by a passing record in the feature's own `security/records/` (a CI record for `ci`), and its remediation task asks for one instead of a test. The `cargo-mutants` adapter fails closed when the run wrote no fresh `outcomes.json`. (TS-30)
- Evidence from test paths named in a requirement's `[SR-###]` tasks and from `requirements[].evidence`, listed under `evidence.named`. With `evidence_markers: []` these are the evidence, and remediation tasks ask to name the test path. (TS-06, TS-27)
- C14 (LOW): a bare `SR-###` in non-test source while several features define it. (TS-26)
- `append:` in patches adds list items to an entry, e.g. an acceptance scenario, without restating the list. (TS-17)
- `fmt [file] [--check]` rewrites an agent-written patch, incoming model, or verdicts file in block style and reports unknown keys. (TS-12, TS-25)
- `stride` profile 0.3: technique `integrity-check-mistaken-for-authentication` (Spoofing, always applicable, CWE-290/345); `injection` names CWE-117 and CWE-150; techniques carry check hints, printed by `techniques`, including "does any acceptance scenario change the length?" for authenticated formats. Existing models list the new technique as `uncovered` until it is evaluated. (TS-13, TS-18, TS-20)

### Changed

- C5 is MEDIUM and names the line when the id appears untagged in a task (`(SR-004)`), instead of HIGH "has no task". (TS-22)
- C6 is HIGH only once converge has run for the feature; before that it stays MEDIUM. (TS-14)
- C3 flags a threat mitigated only by deterrents (MEDIUM). (TS-24)
- C9 names the changed sections of `spec.md`/`plan.md` and recommends `rehash --feature-dir <dir>` when only wording sections changed, the model command otherwise. Sources record a short hash per heading; `rehash` adds them to older models. (TS-28, TS-11)
- `merge --patch` reads `security/incoming-threat-model.patch.yaml` by default and a full merge `security/incoming-threat-model.yaml`, so a patch no longer overwrites the record of the last full model. (TS-16)
- The merge summary counts added, updated, removed, kept, and retired entries per section, dispositions, actors, exclusions, and surfaces included. (TS-05)
- An acceptance scenario written as one sentence, "Given …, when …, then …", is split into `{given, when, then}`. (TS-19)
- Default `test_dirs` include `fuzz` and `benches`. (TS-29)
- `severity.matrix` is gone from the configuration template and manifest defaults; nothing read it.
- A baseline outside the repository is never loaded and is a C2 finding.
- SARIF results carry the line of a line-anchored finding (C14), so code scanning annotates it.
- The `uv` fallback in both wrappers pins major versions: `pyyaml>=6,<7`, `jsonschema>=4,<5`.

### Documentation

- The model command shows acceptance scenarios as objects, lists the `classification` values, says a threat is a `threats[]` entry and never a disposition, and writes free text in block style with quotes. (TS-19, TS-23, TS-31, TS-25)
- The converge command shows a `method: scan` verdict citing a record. (TS-10)
- The design page drops its stale roadmap; ThreatSpec's own threat model covers `record` (T12, T13).
- SARIF output reports tool version `0.4.0`.

## [0.3.2] - 2026-11-29

Fixes from ten repositories running 0.3.1. Ids refer to the field feedback items.

### Added

- `baseline init [--link]` writes the project model at `model.baseline`; `--link` sets `extends` in feature models that have none. `baseline promote <id>… | disposition:<technique> | disposition:*` moves structure, threats, mitigations, decisions, actors, and dispositions from a feature into it; a clashing id is renamed `<id>-2` with its references, and a promotion that would leave the baseline pointing at a feature-only entry is refused. Requirements stay feature-local. (TS-21)
- Feature models inherit the baseline's dispositions; C11 checks an inherited not-applicable disposition against the feature's surfaces unless the feature threatens the technique, and `coverage` and the rendered model mark it `(baseline)`. (TS-21, TS-32)
- C13 (MEDIUM): a technique recorded as a disposition while a threat uses it. (TS-04)
- `.specify/feature.json` and `$SPECIFY_FEATURE_DIRECTORY` select the feature, in Spec Kit's order, and may point anywhere under `specs/`, including `specs/archive/`. (TS-07)

### Changed

- `--feature-dir` and `--repo` work before or after the subcommand, and every command prints `feature: <dir> (from <source>)` on stderr; reports name the source. `validate` without a path validates the feature's model. (TS-03)
- A directory named by `--feature-dir`, `$SPECIFY_FEATURE_DIRECTORY`, or `feature.json` must exist; the engine stops instead of falling back to the newest spec. An explicit `--repo` is used as given, not walked up to the nearest `.git`. (TS-03, TS-07)
- The printed evidence marker is the full directory name (`007-rag-assistant/SR-001`), so it stays unique when a later feature shares the slug; the slug form is still read. (TS-15)
- A qualifier covers every id joined to it (`delivery/SR-001 and SR-002`, `…_sr_001_and_sr_002`). A bare id in a file whose qualified markers all name one feature defining it is listed under `inferred_test_files` for that feature instead of `ambiguous_test_files`; it is a hint for the judge, not evidence. Ids no longer match inside a word (`USR-002`), and `SR-001/SR-002` is two markers. (TS-08, TS-09)
- `merge` refuses unknown keys in threats, mitigations, requirements, and acceptance scenarios, and null-valued unknown attributes: the signature of an unquoted comma in flow style. `converge-apply` refuses unknown verdict keys and a `result` that contradicts the `verdict`. (TS-25)
- An `extends` that names a missing file is a C2 finding; a repository-relative `extends` resolves. New models created by `init` or a first `merge` extend the configured baseline once it exists. (TS-21)

### Fixed

- A second `converge-apply` reported zero open blocking threats once their remediation tasks existed. (TS-01)
- Requirement counts in `check`, `render`, and `coverage` used any passing verification entry; the newest entry decides, and its `verdict` takes precedence over `result`. (TS-02)
- A `threatspec.sources` entry that is not a `{path, sha256}` record crashed `check`, `merge`, `converge-apply`, and `rehash`. It is a C1 finding, and a patch merge or `rehash` drops it. (TS-33)
- CI's engine smoke test resolved the fixture's feature against the repository root.
- SARIF output reports tool version `0.3.2`.

## [0.3.1] - 2026-11-20

Field feedback from updating to 0.3.0 and converging two features of a service with a daemon, a database, and web screens.

### Changed

- `merge --patch` keeps the recorded `spec.md`/`plan.md` hashes. A patch that only changed a technique or a touchpoint used to re-record them and silently clear pending C9 drift, which made every patch an implicit `rehash`. `--record-sources` re-records them when the patch is the answer to the edit (the model command passes it for the `--from-plan` pass and for changes derived from a spec edit). When hashes are kept although a source changed, the merge prints a `note:`. A full merge records them as before.
- `verification.evidence_markers: []` turns marker evidence off instead of falling back to `["SR-"]`: no file is tied to a requirement by marker, `evidence.marker` is `null`, remediation tasks no longer say "mark its test", and the converge and preset tasks prompts find tests from touchpoints and acceptance scenarios. Omitting the key keeps the default.
- The model command asks every rate-limit, lockout, quota, or throttle requirement to name its key and whom that key can lock out; the check command's S4 pass flags one that does not.
- The workflow guide recommends running converge as an independent judge, in a session that did not write the code.

### Fixed

- `converge-scan` listed and stat'ed every file under `test_dirs`, including `node_modules`, before filtering, which took minutes on a web project. In a git work tree it now lists files with `git ls-files` and skips whatever a `.gitignore` excludes; elsewhere it prunes skipped and hidden directories while walking.
- The README's troubleshooting row and the 0.3.0 changelog showed `merge --patch` without the required `--incoming`.
- The CI example in the workflow guide pinned the action to `v0.2.3`.
- SARIF output reports tool version `0.3.1`.

### Documentation

- README troubleshooting: updating a `--dev` install (remove, add, restore `threatspec-config.yml` from `.specify/extensions/.backup/threatspec/`), and C9 still pending after a patch.

## [0.3.0] - 2026-11-19

Field feedback from a full model → plan pass → check → converge cycle on a library project.

### Added

- `merge --patch --incoming <file>`: a partial document keyed by id, so a plan pass or a single correction no longer re-sends the whole model. Each listed entry is merged into the existing one by JSON Merge Patch (RFC 7396): mappings merge, lists and scalars replace, `null` removes a key; an unknown id is added. `threatspec.actors`, `dispositions`, and `exclusions` are upserted by key and `surfaces` are added. Nothing the patch does not name is retired or dropped. A `remove:` list deletes structure entries, mitigations, requirements, and actors, retires threats, and drops `surface:<id>`, `disposition:<technique>`, `exclusion:<entity>`. `verification[]` and `decisions[]` stay append-only. The patched model is validated as a whole; a rejected patch writes nothing.
- `rehash`: re-records the `spec.md`/`plan.md` hashes without touching the model, for a reviewed edit that changes no asset, flow, surface, or trust boundary. `--dry-run` lists what changed. The C9 finding and the check command's S1 pass recommend it; the agent does not run it.
- `techniques [--profiles a,b] [--format md|json]`: prints each profile's asset types, surfaces, techniques, and mitigation patterns. It needs no feature directory. The model command uses it instead of reading the profile YAML.
- `stride` profile 0.2: technique `dependency-compromise` (Tampering, surface `third-party-code`, CWE-1357/1395/494/829, OWASP Top 10:2025 A03) with the patterns `dependency-pinning`, `dependency-gate`, `provenance-verification`, and `sbom-monitoring`. Existing models are unaffected until they record the `third-party-code` surface; `coverage` lists the technique as `surface-absent` until then.

### Changed

- The `authorization` surface now reads as any decision that permits or denies an action, including a rule-based eligibility or entitlement decision without an authenticated principal, so `broken-access-control` applies to such library functions.
- A full `merge` reports what it did on its own: a `note:` line names structure entries it dropped because the incoming model omitted them, and mitigations or requirements it kept although the incoming model omitted them. The stats line gained `removed`.
- The model command chooses the merge mode by run type: complete model for an initial or update run, patch for `--from-plan` and targeted changes.

### Fixed

- `specify extension add --dev` copied the checkout's `.git` directory (and would have copied `.venv`, editor folders, and tool caches) into `.specify/extensions/threatspec/`, because Spec Kit excludes only what `.extensionignore` names. They are now listed, and CI asserts the install is clean.
- Command prompts repeated the user input: agents substitute `$ARGUMENTS` textually, and each command named it two to four times, once inside a sentence. Each prompt now expands it once.
- A full `merge` could never delete a stale mitigation or requirement: one missing from the incoming model was silently re-added. The carry-over is kept as a safeguard, is now reported, and `merge --patch` with `remove:` deletes explicitly.
- SARIF output reports tool version `0.3.0`.

## [0.2.3] - 2026-11-18

### Fixed

- Evidence collection mixed up features. `SR-###` ids are feature-local (features are built on parallel branches, so no project-wide sequence exists), but `converge-scan` counted every test file mentioning `SR-001` as evidence, including tests written for another feature's `SR-001`. A bare marker now counts only while no other feature defines the same id; otherwise the file is listed under the new `evidence.ambiguous_test_files` (with `also_defined_in`). A qualified marker always counts for the feature it names and never for another: `rag-assistant/SR-001`, `007-rag-assistant/SR-001`, or the identifier form `test_rag_assistant_sr_001`. A slug shared by two features does not qualify; the full directory name does. Timestamp-prefixed feature directories are supported. Repositories whose SR numbers are not shared see no change.
- `converge-apply` rejects a `verified` verdict whose evidence is an ambiguous test file or a file marked for another feature, and names the marker to use. Evidence pointers are matched in `path::test`, `path:line`, and `path#L…` form.
- The docs claimed `SR-###` ids are unique across features. They are now documented as feature-local, with `<feature-dir>/SR-###` as the cross-feature reference form (methodology, format reference, configuration, design decisions), a new "Tagging tests" section in the workflow guide, a README troubleshooting entry, and threat T11 in ThreatSpec's own threat model. The baseline rule is unchanged: a feature must not reuse a baseline id.
- SARIF output reports tool version `0.2.3`.

### Added

- `converge-scan` reports `evidence.other_feature_test_files` and `evidence.marker`, the qualified form tests should use. Remediation tasks name it, and the companion preset's tasks instruction asks for it on every new security test, so new tests are unambiguous from the start.

### Changed

- `converge-scan` reads sibling feature models once per run instead of once per requirement.

## [0.2.2] - 2026-11-17

### Fixed

- Task parsing missed bold task ids (`- [ ] **T001** …`), in-progress checkboxes (`- [~]`), and inserted ids with a letter suffix (`T006a`). When ids were bold, no `[SR-###]` tag was seen, so every requirement got a false C5 ("no task"). These forms are now recognised; `[~]` counts as open.
- `converge-apply` computes the next task number from the leading digits, so a suffixed id such as `T006a` counts as 6 and cannot crash the append.
- `converge-apply` writes `threat-model.yaml` after appending remediation tasks, so a failure while appending leaves the model untouched instead of half-applied.
- A feature requirement that reuses an `SR-###` id from the baseline silently replaced the baseline requirement in the merged view. `validate`, `merge`, and `check` (as C2, critical) now reject the clash and name the baseline's highest id to continue from.
- SARIF output reports tool version `0.2.2`.

## [0.2.1] - 2026-11-09

### Fixed

- `converge-apply` ignored risk decisions for security requirements: an unverified `SR-###` always blocked convergence and got a remediation task, contrary to the documented Definition of Converged. An `SR-###` whose linked threats all carry an unexpired `accepted`/`transferred` decision no longer blocks, gets no task, and is listed under `requirements.risk_accepted` (shown as "covered by decision" in the report and scoreboard). Partial coverage and expired decisions still block.
- SARIF output reports tool version `0.2.1`.

## [0.2.0] - 2026-09-27

### Added

- `site/`: a [Zola](https://www.getzola.org/) static site (landing page + docs) published to GitHub Pages at https://hupe1980.github.io/spec-kit-threatspec/ by a new `pages.yml` workflow. It replaces the unstyled `docs/` folder and carries the same pages: methodology, the threat-model format reference, workflow integration, design and roadmap, the publishing checklist, and ThreatSpec's own threat model.
- Configuration reference page: every key, its default, what reads it, and the merge order.

### Changed

- Documentation shows commands in the hyphenated skills form (`/speckit-threatspec-model`) used by Claude Code, Copilot, Cursor and most other agents; the README explains the dotted form (`/speckit.threatspec.model`) that opencode, gemini and qwen use. Command bodies still use `__SPECKIT_COMMAND_*__` tokens, and a test now rejects either literal form in them.
- README, `config-template.yml`, and `examples/README.md` link to the documentation site instead of `docs/`, and the `documentation` URL in `catalog.json` points to the site instead of the README.
- `.extensionignore` excludes `site/` from installs, in place of `docs/`.
- SARIF output reports tool version `0.2.0`.

### Fixed

- `config-template.yml` said any `SPECKIT_THREATSPEC_<SECTION>_<KEY>` variable overrides config. Only `SPECKIT_THREATSPEC_ENFORCEMENT` and `SPECKIT_THREATSPEC_PROFILES` are read, and the comment now says so.

## [0.1.0] - 2026-09-21

### Added

**Commands**

- `speckit.threatspec.model`: create or incrementally update an OTM-compatible `threat-model.yaml` from `spec.md` and `plan.md`; publish `SR-###` security requirements into `spec.md` between managed markers. Existing ids, statuses, decisions, and verification history survive; threats that disappear are retired, not deleted.
- `speckit.threatspec.check`: deterministic checks C1–C12 (schema, dangling references, coverage, decisions, drift, severity, applicability, open questions) with `md`, `json`, and `sarif` output, plus ten semantic passes.
- `speckit.threatspec.converge`: evidence-based verification of every `SR-###`, append-only verification history, convergence report, and appended `Security Convergence` tasks. `verified` requires an inspectable evidence pointer; re-running does not duplicate tasks.

**Engine**

- `scripts/python/threatspec.py` with bash and PowerShell wrappers; subcommands `paths`, `init`, `validate`, `merge`, `render`, `check`, `coverage`, `converge-scan`, `converge-apply`. PyYAML is the only requirement; `jsonschema` enables full schema validation.
- JSON Schema `schemas/threat-model.schema.json`, an Open Threat Model superset with `threatspec`, `requirements`, `verification`, and `decisions` keys.
- `coverage`: technique × surface × threat/disposition and `SR-###` → threats/mitigations/tasks/verification tables.
- Runs without an agent: exit codes reflect severity, output is CI-ready, and hashes and reported paths are stable across Linux, macOS, and Windows.

**Model semantics**

- Three-state dispositions per technique, plus `needs-clarification` threats that carry `severity: unrated`, stay out of severity counts, and surface as check C12.
- `threatspec.exclusions` records spec entities deliberately left out of the model, with a mandatory reason, and silences C8 for them.
- Risk decisions (`accepted`, `transferred`) require owner, rationale, and expiry.
- Drift detection hashes `spec.md` without the ThreatSpec-managed block, so rendering is never mistaken for a spec change.
- Tasks link to requirements through `[SR-###]` bracket tags only, so prose ranges cannot inflate coverage.

**Profiles**

- `stride` (STRIDE per element), `llm` (OWASP Top 10 for LLM Applications 2026, MITRE ATLAS), `agent` (OWASP Top 10 for Agentic Applications 2026, MAESTRO layers), each with applicability surfaces and edition-pinned framework mappings.

**Integration**

- Seven optional lifecycle hooks (`after_specify` through `before_converge`) and own hook points (`before/after_threatspec_*`) for other extensions to chain on.
- Companion preset `threatspec-sdd` (append overrides for `tasks`, `analyze`, `converge`, `checklist`) and workflow `secure-sdd`.
- Composite GitHub Action (`action.yml`) that runs the check and uploads SARIF to code scanning.
- `catalog.json` at the repository root: an installable self-hosted catalog with a tag-pinned download URL.

**Documentation and tests**

- `docs/`: methodology, threat-model format reference, workflow integration, design and roadmap, publishing checklist, and ThreatSpec's own threat model.
- `examples/rag-assistant`: a complete first-pass model produced by the model command from a bare spec, with rendered view, check report, and coverage table, kept valid by tests.
- Test suite covering the manifest, schema, checks, merge, render, convergence, and the shipped example; CI on Linux and Windows across Python 3.11 and 3.13.

[Unreleased]: https://github.com/hupe1980/spec-kit-threatspec/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/hupe1980/spec-kit-threatspec/compare/v0.4.3...v0.5.0
[0.4.3]: https://github.com/hupe1980/spec-kit-threatspec/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/hupe1980/spec-kit-threatspec/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/hupe1980/spec-kit-threatspec/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/hupe1980/spec-kit-threatspec/compare/v0.3.2...v0.4.0
[0.3.2]: https://github.com/hupe1980/spec-kit-threatspec/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/hupe1980/spec-kit-threatspec/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/hupe1980/spec-kit-threatspec/compare/v0.2.3...v0.3.0
[0.2.3]: https://github.com/hupe1980/spec-kit-threatspec/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/hupe1980/spec-kit-threatspec/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/hupe1980/spec-kit-threatspec/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/hupe1980/spec-kit-threatspec/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/hupe1980/spec-kit-threatspec/releases/tag/v0.1.0
