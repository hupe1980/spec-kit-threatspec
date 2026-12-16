+++
title = "Configuration reference"
description = "Every threatspec-config.yml key, its default, what reads it, and the four-layer precedence order."
weight = 40
template = "docs-page.html"
+++

ThreatSpec reads one configuration object per repository. Every key is optional; the engine falls back to a documented default for each. `config-template.yml` at the repository root is the annotated copy to start from.

## Where the file lives

`specify extension add threatspec` writes `.specify/extensions/threatspec/threatspec-config.yml` from `config-template.yml` and never overwrites an existing one. Commit `threatspec-config.yml`; keep machine-specific values in `threatspec-config.local.yml`, which Spec Kit gitignores.

## Precedence

`load_config()` merges four layers, each overriding the one above it:

| # | Layer | Source |
|---|---|---|
| 1 | Extension defaults | `config.defaults` in `extension.yml` |
| 2 | Project config | `.specify/extensions/threatspec/threatspec-config.yml` |
| 3 | Local overrides | `.specify/extensions/threatspec/threatspec-config.local.yml` |
| 4 | Environment | `SPECKIT_THREATSPEC_*` |

Merging is recursive: a mapping in a later layer is merged key by key into the earlier one rather than replacing it wholesale. A scalar or a list, by contrast, is replaced outright — setting `profiles: [llm]` in the project config discards the default `[stride]`, it does not append to it.

## Checking the configuration

A key the engine does not know has no effect, so a typo or a key an upgrade removed would otherwise go unnoticed. `config check` reports, and `check` repeats as C16:

| Problem | Severity |
|---|---|
| An unknown key, with the known keys at that level | low |
| A key a release removed, naming the release: `severity.matrix` (0.4.0), `verification.scanners` (0.5.0) | low |
| A mistyped value (`test_dirs: tests` instead of a list) or a value outside its set (`diagram: plantuml`) | low |
| A profile that does not exist (its techniques are silently not applied) | medium |
| `model.baseline` set, but the file does not exist, so new models get `extends: null` | low |
| `evidence_markers` set while git ignores `specs/` | low |
| A reinstall replaced the configuration with the template while `.specify/extensions/.backup/threatspec/` holds a different one | medium |

```bash
threatspec.sh config check      # the problems above; exit 1 when one is medium or worse
threatspec.sh config show       # the effective configuration, the derived evidence markers, the validator
threatspec.sh config restore    # copy the reinstall backup back (--dry-run shows the difference)
```

`paths --json` lists the same problems under `CONFIG_WARNINGS`, which every command reads first.

## Environment variables

Exactly two are recognised:

| Variable | Effect |
|---|---|
| `SPECKIT_THREATSPEC_ENFORCEMENT` | Replaces `enforcement`. |
| `SPECKIT_THREATSPEC_PROFILES` | Replaces `profiles`; comma-separated, whitespace trimmed. |

```bash
SPECKIT_THREATSPEC_PROFILES=stride,llm SPECKIT_THREATSPEC_ENFORCEMENT=strict \
  .specify/extensions/threatspec/scripts/bash/threatspec.sh check
```

There is no general `SPECKIT_THREATSPEC_<SECTION>_<KEY>` form. Nested keys such as `verification.test_command` cannot be set from the environment; use the local override file.

## Keys

### `profiles`

```yaml
profiles: [stride]   # add llm, agent when the feature calls a model or runs an agent
```

Threat catalogs applied when generating and checking a model. Default `[stride]`, which is also what the scaffolded file sets. Each enabled profile asks for a threat or a disposition per technique, so enable `llm` and `agent` only where their surfaces exist. Each name resolves to `profiles/<name>.yaml`, which supplies surfaces, techniques, and mitigation patterns.

A feature's own `threat-model.yaml` wins over this setting. The engine reads `threatspec.profiles` from the model first and only falls back to the configured value when the model does not pin one, so an existing feature keeps the profiles it was generated with even after the repository default changes.

| Profile | Catalog |
|---|---|
| `stride` | STRIDE per element (default), plus `dependency-compromise` and `unsafe-build-configuration` (OWASP Top 10:2025 A03, SLSA) and techniques that need no attacker (`durability-failure`, `stale-derived-state`, `output-integrity`, `operational-degradation`), and `signature-domain-confusion`. Supplies the severity matrix. |
| `llm` | OWASP Top 10 for LLM Applications 2026, MITRE ATLAS |
| `agent` | OWASP Top 10 for Agentic Applications 2026, MAESTRO layers |

### `enforcement`

```yaml
enforcement: warn   # warn | strict
```

Controls the exit code of the check command and the advice the agent gives. Default `warn`.

| Worst finding | `warn` | `strict` |
|---|---|---|
| critical | 2 | 2 |
| high | 1 | 1 |
| medium | 0 | 1 |
| low or none | 0 | 0 |

Under `strict` the check command also states that implementation must not proceed while a CRITICAL finding is open. The `--enforcement` flag overrides the configured value for one run, and `--strict` forces `strict` regardless of both.

### `severity`

```yaml
severity:
  block_on: [critical]
```

`block_on` lists the severities that prevent convergence while a threat of that severity is still `open`. Default `[critical]`. Compared against the threat's `severity_override.level` when present, then its stated `severity`, else the severity the matrix computes from `risk.likelihood` and `risk.impact`.

The likelihood × impact matrix comes from the first loaded profile that declares `severity_matrix`, in practice `profiles/stride.yaml`: levels `low: 0, medium: 34, high: 67` on OTM's 0–100 scale and a 3×3 grid. To change it, edit or add a profile.

### `risk_acceptance`

```yaml
risk_acceptance:
  require_owner: true
  max_duration_days: 180
```

Governs check C7 over `decisions[]`. A decision must carry `owner`, `rationale`, and `expires`; anything missing is a **high** finding. Setting `require_owner: false` drops `owner` from that required set. `max_duration_days` (default 180) caps how far ahead `expires` may sit; exceeding it is a **medium** finding that names the latest allowed date. Decisions are human-owned: a re-merge never changes one, and the merge prints a note when the incoming model differs. An expiry already in the past, or one that is not `YYYY-MM-DD`, is **high**.

### `model`

```yaml
model:
  baseline: .specify/memory/threat-model.yaml
  write_requirements_to_spec: true
  render_markdown: true
  diagram: mermaid
```

| Key | Default | Effect |
|---|---|---|
| `baseline` | `.specify/memory/threat-model.yaml` | Project model for what features share: trust zones, assets, actors, threats, mitigations, decisions, dispositions. `baseline init` creates it, `baseline promote` fills it. New feature models extend it once it exists, as a path relative to the feature directory; until then the model command notes that it is absent, and C16 reports it. Set `null` for no baseline. |
| `write_requirements_to_spec` | `true` | Publishes the `SR-###` block into `spec.md` between `<!-- threatspec:begin -->` and `<!-- threatspec:end -->`. `render --no-spec` overrides it for one run. |
| `render_markdown` | `true` | Writes the human-readable `threat-model.md`. `render --no-markdown` overrides it for one run. |
| `diagram` | `mermaid` | `mermaid` embeds a data-flow diagram in `threat-model.md`; `none` omits it. |

### `verification`

```yaml
verification:
  test_command: ""
  test_dirs: [tests, test, spec, __tests__, fuzz, benches]
  # evidence_markers: ["SR-"]
  # test_patterns: ["*.test.*", "*.spec.*", "*_test.*", "*_tests.*", "test_*.*", "*_spec.*", "*Test.*", "*Tests.*"]
```

| Key | Default | Consumed by | Effect |
|---|---|---|---|
| `test_dirs` | `[tests, test, spec, __tests__, fuzz, benches]` | engine | Directories searched when collecting evidence, including `fuzz/fuzz_targets`. Each entry is a path from the repository root (`backend/tests`, `web/e2e`). In a git work tree the engine lists files with `git ls-files`, so anything a `.gitignore` excludes is skipped; elsewhere it walks the tree and never enters `node_modules`, `dist`, `build`, `target`, `vendor`, `coverage`, `__pycache__`, or hidden directories. |
| `test_patterns` | see above | engine | File names of test sources outside `test_dirs`: colocated tests such as `src/views/Panel.test.ts`, `pkg/auth_test.go`, `app/test_cli.py`. They count as evidence and C14 skips them. The `#[cfg(test)]` part of any Rust source is a test source too, so unit tests that need crate-private items count where they live (`src/verify.rs::tests::rejects_forged`); the code above it stays production code. |
| `evidence_markers` | unset | engine | Substrings searched in test sources to tie a test to a requirement. Unset means `["SR-"]`, or `[]` when git ignores `specs/` (`git check-ignore specs`): a project that keeps its plans local keeps their ids out of its code. A marker may be qualified with the feature (`007-rag-assistant/SR-001`, `test_rag_assistant_sr_001`); a bare one counts only while no other feature defines the same id. With `[]`, evidence comes from test paths named in the requirement's `[SR-###]` tasks and from `requirements[].evidence`, `evidence.marker` is `null`, and remediation tasks ask to name the test path. `config show` prints the effective value. |
| `test_command` | `""` (none) | agent | When non-empty, converge runs exactly this command once from the repository root and treats per-test results as evidence. Empty means evidence is located but nothing is executed. `--run-tests` in `$ARGUMENTS` also triggers it, but only if a command is configured. For Cargo, enable the features gated tests need (`cargo test --locked --all-features`): `cargo test` skips a test behind `required-features` or `#[cfg(feature = …)]` silently, and `converge-scan` notes such evidence under `notes` and `evidence.feature_gated`. |

The engine never executes `test_command`. `converge-scan` echoes it under `config.verification`, and the converge command prompt decides what to run. Running anything is opt-in: with no `test_command` set and no `--run-tests`, converge reads artifacts and runs nothing. A scanner or any other check that proves a requirement is recorded with `threatspec.sh record --requirement SR-### -- <command>` (the 0.4 `scanners` key is gone).
