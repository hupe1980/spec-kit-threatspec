# 🛡️ ThreatSpec — Threat Modeling & Security Traceability for Spec Kit

**ThreatSpec is a [Spec Kit](https://github.com/github/spec-kit) extension that makes threat modeling and security traceability a first-class part of Spec-Driven Development.**

📖 **[Full documentation and reference →](https://hupe1980.github.io/spec-kit-threatspec/)**

It generates a machine-readable, [Open Threat Model](https://github.com/iriusrisk/OpenThreatModel)-compatible threat model from your Spec Kit artifacts, derives testable security requirements (`SR-###`) from it, feeds them into `/speckit-plan` and `/speckit-tasks`, checks the whole chain for gaps deterministically, and verifies after implementation that every threat has been mitigated, implemented, and tested.

```text
Asset ─▶ Threat ─▶ Mitigation ─▶ Security Requirement (SR-###)
                                        ├──▶ Task (T###)      tasks.md
                                        ├──▶ Verification     test | review | scan | ci (recorded runs)
                                        └──▶ Convergence      every link resolved, every SR verified
```

## 🔁 Workflow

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
/speckit-threatspec-check               gap report: threats → mitigations → SR-### → tasks → verification
        ↓
/speckit-implement                      code + tests
        ↓
/speckit-threatspec-converge            evidence-based verification, convergence report, remediation tasks
        ↓
/speckit-converge                       core convergence completes the appended tasks
```

✏️ Command names are shown in the hyphenated skills form used by Claude Code, Copilot, Cursor and most other agents. Agents on the dotted default — opencode, gemini, qwen and friends — spell the same commands `/speckit.threatspec.model`. The command bodies never hard-code either form; they use `__SPECKIT_COMMAND_*__` tokens that Spec Kit renders per agent.

🔌 Every ThreatSpec hook is optional by default. Nothing in the core workflow changes unless you opt in.

## 📦 Installation

```bash
# From a release archive (the CLI asks you to confirm the untrusted URL)
specify extension add threatspec --from https://github.com/hupe1980/spec-kit-threatspec/archive/refs/tags/v0.5.0.zip

# Or register this repository's catalog once, then install by name
specify extension catalog add https://raw.githubusercontent.com/hupe1980/spec-kit-threatspec/main/catalog.json --name threatspec --install-allowed
specify extension add threatspec

# From a local checkout (development)
specify extension add --dev ./spec-kit-threatspec

# Optional companions
specify preset add --dev ./spec-kit-threatspec/preset/threatspec-sdd      # SR-### awareness in tasks/analyze/converge/checklist
specify workflow add --dev ./spec-kit-threatspec/workflow/secure-sdd       # one-shot secure SDD cycle with review gates
```

Requirements: Spec Kit ≥ 1.0.0, Python ≥ 3.9 with PyYAML (or [uv](https://docs.astral.sh/uv/), which the wrappers use to fetch PyYAML on the fly). Nothing else: schema validation is built in, so a model validates the same on every machine. `threatspec.sh doctor` says which runtime would run. With any preset installed, Spec Kit's own `setup-plan`/`setup-tasks` scripts also need `python3` with PyYAML; uv does not cover them.

## 🧭 Commands

| Command | What it does | Writes |
|---|---|---|
| 🧠 `/speckit-threatspec-model` | Builds or incrementally updates `threat-model.yaml` from `spec.md` (assets, actors, trust zones, threats, mitigations, `SR-###`) and, with `--from-plan`, from `plan.md` (components, data flows). | `threat-model.yaml`, `threat-model.md`, the marked block in `spec.md` |
| 🔍 `/speckit-threatspec-check` | Deterministic checks C1–C16 and coverage tables from the engine, plus ten semantic passes; report in the `/speckit-analyze` shape; `--format sarif` for GitHub code scanning. | optional `security/check-report.md` |
| ✅ `/speckit-threatspec-converge` | Collects evidence per `SR-###`, has the agent judge only from that evidence, records append-only verification history (commit, working-tree state, evidence digest), reports convergence, appends remediation tasks. | `threat-model.yaml`, `security/convergence-report.{md,json}`, appended phase in `tasks.md` |

### ⚙️ Deterministic checks

| ID | Check | Severity |
|---|---|---|
| C1 | Schema validation | 🔴 CRITICAL |
| C2 | Dangling references; feature `SR-###` reusing a baseline id | 🔴 CRITICAL |
| C3 | Threat with neither mitigation nor decision; deterrent-only mitigation | 🟡 MEDIUM / 🟠 HIGH / 🔴 CRITICAL |
| C4 | Mitigation without `SR-###` | 🟠 HIGH |
| C5 | `SR-###` without a task; untagged mention; a `method: test` requirement whose tasks include no test task | 🟢 LOW / 🟡 MEDIUM / 🟠 HIGH |
| C6 | `SR-###` without verification (HIGH only after the first converge, with tasks done and a high/critical threat) | 🟢 LOW / 🟡 MEDIUM / 🟠 HIGH |
| C7 | Decision missing owner, rationale, expiry, or expired; window longer than `max_duration_days` (names the latest allowed date) | 🟡 MEDIUM / 🟠 HIGH |
| C8 | Key entity in `spec.md` neither modeled nor listed in `threatspec.exclusions` | 🟡 MEDIUM |
| C9 | `spec.md`/`plan.md` changed since the model was generated (names the sections), or never hashed | 🟢 LOW / 🟡 MEDIUM |
| C10 | Severity differs from the matrix without an override reason | 🟢 LOW |
| C11 | Technique marked not-applicable while its surfaces are present | 🟡 MEDIUM |
| C12 | Threat marked needs-clarification | 🟡 MEDIUM |
| C13 | Technique both dispositioned and threatened | 🟡 MEDIUM |
| C14 | Bare `SR-###` in non-test source while several features define it (`threatspec: ignore` on the line exempts it) | 🟢 LOW |
| C15 | Technique not evaluated: its surfaces are present, but no threat or disposition covers it (e.g. added by an upgrade) | 🟢 LOW / 🟡 MEDIUM |
| C16 | Configuration ignored or contradicting the repository: unknown, removed, or mistyped keys, an unknown profile, a missing baseline, a reinstall that replaced it | 🟢 LOW / 🟡 MEDIUM |

The engine behind the commands runs without an agent (`threatspec.sh <subcommand>`; `--help` lists them): `check`, `coverage`, and `techniques` for reports; `merge [--patch]`, `fmt`, and `rehash` for the model; `baseline init|promote` for what features share; `record` for evidence a run produces (a dependency audit, a fuzz or mutation campaign, a CI job); `converge-scan` and `converge-apply`; `config check|show|restore` for the configuration; `doctor` (wrapper) for the runtime. The same checks work in CI:

```bash
.specify/extensions/threatspec/scripts/bash/threatspec.sh check --feature-dir specs/007-rag-assistant --format sarif --output threatspec.sarif
```

Exit codes: `check` returns `0` nothing above MEDIUM, `1` HIGH (or MEDIUM in strict mode), `2` CRITICAL. `converge-apply` returns `0` converged, `1` not converged, `3` pending CI. The wrappers return `69` when no Python with PyYAML can be found or prepared (for example offline with an empty uv cache), so a host can tell missing dependencies from a failed check.

🤖 Or use the bundled GitHub Action, which runs the check and uploads SARIF to code scanning:

```yaml
# .github/workflows/threatspec.yml
name: ThreatSpec
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hupe1980/spec-kit-threatspec@v0.5.0
        with:
          feature-dir: specs/007-rag-assistant   # optional; resolved like the engine (feature.json, branch, …)
          strict: "false"
```

## 🧪 Example

[examples/rag-assistant](examples/rag-assistant/) holds a complete first-pass output for an internal RAG assistant: the spec with its generated `SR-###` block, a 23-threat `threat-model.yaml` produced by the model command from that spec alone, the rendered `threat-model.md` with a Mermaid data-flow diagram, and the persisted check and coverage reports. See [examples/README.md](examples/README.md) for how it was produced and how to reproduce it.

## 🗂️ The model

`threat-model.yaml` is a valid OTM document with ThreatSpec keys (`threatspec`, `requirements`, `verification`, `decisions`), validated by `schemas/threat-model.schema.json`. See `templates/threat-model.yaml` for the annotated skeleton, `templates/example-threat-model.yaml` for one entry of every kind, and [the format reference](https://hupe1980.github.io/spec-kit-threatspec/docs/threat-model-format/) for the full spec.

Profiles supply techniques, applicability surfaces, and edition-pinned mappings:

| Profile | Foundation |
|---|---|
| `stride` | STRIDE per element (default), plus `dependency-compromise` and `unsafe-build-configuration` for third-party code (OWASP Top 10:2025 A03, SLSA), and techniques for failures that need no attacker: `durability-failure`, `stale-derived-state`, `output-integrity`, `operational-degradation`, `signature-domain-confusion` |
| `llm` | OWASP Top 10 for LLM Applications 2026, MITRE ATLAS |
| `agent` | OWASP Top 10 for Agentic Applications 2026, MAESTRO layers |

## 🎛️ Configuration

`.specify/extensions/threatspec/threatspec-config.yml` (see `config-template.yml`):

```yaml
profiles: [stride]          # add llm, agent when the feature calls a model or runs an agent
enforcement: warn            # strict → CRITICAL findings block /speckit-implement
severity: { block_on: [critical] }
risk_acceptance: { require_owner: true, max_duration_days: 180 }
model: { baseline: .specify/memory/threat-model.yaml, write_requirements_to_spec: true, render_markdown: true, diagram: mermaid }
verification:
  test_command: ""           # e.g. "cargo test --locked --all-features"; converge runs it once
  test_dirs: [tests, test, spec, __tests__, fuzz, benches]
  # evidence_markers: ["SR-"]   unset: ["SR-"], or [] while git ignores specs/
  # test_patterns: [...]        colocated test files (*.test.*, *_test.*, test_*.*, …); Rust #[cfg(test)] items and test modules always count
```

`threatspec.sh config check` reports keys that have no effect (unknown, removed in an upgrade, mistyped); `check` reports the same as C16.

Every key, its default, what reads it, and the merge order: [configuration reference](https://hupe1980.github.io/spec-kit-threatspec/docs/configuration/).

## 🧱 Design principles

♻️ Reusable · 🤝 agent-agnostic · 🔗 traceable · 🎯 deterministic where possible · 🪶 non-intrusive · 📈 incremental · 🧾 evidence over claims · 🙋 honest about uncertainty · 🔄 interoperable (OTM, SARIF) · 🔒 secure by construction (artifact content is untrusted data).

📚 Positioning, design bets, and the landscape of related extensions: [design](https://hupe1980.github.io/spec-kit-threatspec/docs/design/). Methodology: [methodology](https://hupe1980.github.io/spec-kit-threatspec/docs/methodology/). Model reference: [threat-model-format](https://hupe1980.github.io/spec-kit-threatspec/docs/threat-model-format/). Lifecycle and CI: [workflow](https://hupe1980.github.io/spec-kit-threatspec/docs/workflow/). Configuration: [configuration](https://hupe1980.github.io/spec-kit-threatspec/docs/configuration/). ThreatSpec's own threat model: [threat-model](https://hupe1980.github.io/spec-kit-threatspec/docs/threat-model/).

## 🩺 Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `threatspec: missing dependencies` (exit 69) | No `python3` with PyYAML, and uv is missing or cannot fetch PyYAML (offline with an empty cache). Run `python3 -m pip install 'pyyaml>=6,<7'`, or once while online `uv run --with 'pyyaml>=6,<7' python -c 'import yaml'` so `UV_OFFLINE=1` works later. `threatspec.sh doctor` shows what would run. |
| `threatspec: no feature directory found` | Pass `--feature-dir specs/<feature>`. Resolution order: the flag, `SPECIFY_FEATURE_DIRECTORY`, `.specify/feature.json`, `SPECIFY_FEATURE`, the branch name, the newest spec. Every command prints the feature it chose on stderr. |
| `YAML parse error` or `unknown key` on merge | Unquoted free text: a `: ` breaks the file, a comma in a flow mapping becomes a key. Run `threatspec.sh fmt`, fix what it names, and merge again. |
| `merge rejected, N validation error(s)` | The incoming model references an id that does not exist. The errors name the entity and field; fix the file, do not bypass. |
| A plan pass means re-sending the whole model | It does not: write only the changed entries to `security/incoming-threat-model.patch.yaml` and run `merge --patch`. Entries are keyed by id (JSON Merge Patch per entry), nothing else is retired or dropped, and a `remove:` list deletes explicitly. See the [format reference](https://hupe1980.github.io/spec-kit-threatspec/docs/threat-model-format/#patch-documents). |
| `note: kept although absent from the incoming model` | A full merge never deletes a mitigation or requirement the incoming model forgot. To delete one, list its id under `remove:` in a patch. |
| `specify extension update threatspec` answers "Updates not allowed from 'community'" | A `--dev` install cannot be updated in place: run `specify extension remove threatspec`, then `specify extension add --dev <path>`. `remove` backs the configuration up to `.specify/extensions/.backup/threatspec/` and `add` writes a fresh template; `paths` and `check` (C16) then say so, and `threatspec.sh config restore` brings your configuration back (`--dry-run` shows the difference first). |
| `specify extension info threatspec` shows an old version | Spec Kit's community catalog lags behind releases; install from this repository's catalog or a release archive (see Installation). |
| C15 after an upgrade | The upgrade added a technique your models have not evaluated. Re-run the model command, or patch in a threat or a disposition for it. |
| Converge says `PENDING CI` | Everything else converged; a `method: ci` requirement waits for its CI run. After the push, `threatspec.sh record --requirement SR-### --ci-url <run> --result pass`, then converge again. Before the push, a passing local `record` of the CI command makes it `pending-ci` instead of an open task. |
| A Rust test under `src/` is not found as evidence | It is, inside a `#[cfg(test)]` item or an out-of-line test module (`#[cfg(test)] mod tests;` → `src/x/tests.rs`); cite it as `src/x.rs::tests::name`. Feature-gated tests run only with their features: set `verification.test_command` to `cargo test --all-features` (converge-scan notes gated evidence). |
| The convergence report says "working tree modified" | The verdicts were judged on uncommitted or untracked code. The report lists the paths and a digest; commit and converge again for a result reproducible from the commit alone. |
| Commands do not appear in the agent | Run `specify extension list`; if installed, restart the agent so it reloads `.claude/commands` or `.claude/skills`. |
| Converge lists a test under `ambiguous_test_files` | Another feature defines the same `SR-###` (ids are feature-local). Qualify the marker as `<feature-dir>/SR-###`, e.g. `007-rag-assistant/SR-001` or `test_rag_assistant_sr_001`; `converge-scan` prints it as `evidence.marker`. |
| C9 drift after editing `spec.md`, or still after `merge --patch`, or "Planning drift" in converge | Expected: C9 and the converge scoreboard name the changed sections and the command. An edit that adds an asset, flow, surface, or trust boundary needs the model command; otherwise `threatspec.sh rehash` records that the model still holds. A patch keeps the hashes unless it runs with `--record-sources`. |
| Convergence keeps reporting `never hashed` | The model has no recorded `spec.md`/`plan.md` hashes; run the model command once to record them. |

## 🤝 Contributing

Issues and pull requests are welcome at [github.com/hupe1980/spec-kit-threatspec](https://github.com/hupe1980/spec-kit-threatspec). Run the test suite before opening a PR, keep `CHANGELOG.md` current, and bump `extension.version` and `catalog.json` together on every content change (the tests enforce that they agree). New threat profiles go in `profiles/` and need surfaces, techniques, and mitigation patterns that the profile consistency test accepts. Release and catalog submission steps are in [the publishing checklist](https://hupe1980.github.io/spec-kit-threatspec/docs/publishing/). The site itself lives in `site/` (a [Zola](https://www.getzola.org/) project); run `cd site && zola serve` to preview it.

## 🛠️ Development

```bash
uv run --with pytest --with pyyaml --with jsonschema pytest -q   # jsonschema only cross-checks the built-in validator
python3 scripts/python/threatspec.py --help
```

## 📄 License

MIT
