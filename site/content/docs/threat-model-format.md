+++
title = "threat-model.yaml reference"
description = "Field-by-field reference for threat-model.yaml: the OTM-compatible schema, identifiers, threats, mitigations, requirements, verification, decisions, and reference rules."
weight = 20
template = "docs-page.html"
+++

`threat-model.yaml` is the canonical, machine-readable threat model of one feature. It is a valid [Open Threat Model](https://github.com/iriusrisk/OpenThreatModel) 0.2 document extended with four ThreatSpec keys. The JSON Schema is `schemas/threat-model.schema.json`; the engine validates against it and against the reference rules below on every write.

## Top level

| Key | Origin | Purpose |
|---|---|---|
| `otmVersion` | OTM | `"0.2.0"` |
| `project` | OTM | `id`, `name`, optional `description`, `attributes` |
| `threatspec` | ThreatSpec | `version`, `generated`, `profiles`, `extends`, `sources`, `actors`, `surfaces`, `dispositions`, `exclusions` |
| `trustZones` | OTM | zones with `risk.trustRating` 0–100 |
| `assets` | OTM | data and capabilities with `risk.{confidentiality,integrity,availability}` and `attributes.{type,classification,source,capabilities}` |
| `components` | OTM | `type`, `parent.trustZone`, optional `threats[]` with `state` and `mitigations[]` |
| `dataflows` | OTM | `source`, `destination` (component, actor, or trust zone id), `assets`, `attributes.crosses` |
| `threats` | OTM + attributes | see below |
| `mitigations` | OTM + attributes | see below |
| `requirements` | ThreatSpec | `SR-###` security requirements |
| `verification` | ThreatSpec | append-only evidence history |
| `decisions` | ThreatSpec | accepted or transferred risks |

## Identifiers

| Entity | Pattern | Example |
|---|---|---|
| actor | `actor.<slug>` | `actor.content-author` |
| trust zone | `tz.<slug>` | `tz.internal` |
| asset | `asset.<slug>` | `asset.rag-corpus` |
| component | `component.<slug>` | `component.agent` |
| data flow | `flow.<slug>` | `flow.retrieved-context` |
| threat | `threat.<slug>` | `threat.rag-poisoning` |
| mitigation | `mitigation.<slug>` | `mitigation.context-isolation` |
| requirement | `SR-###` | `SR-003` |
| verification | `verification.<slug>` | `verification.sr-003.2026-09-21` |
| decision | `decision.<slug>` | `decision.model-extraction` |

Ids are immutable. A renamed or superseded threat keeps its entry with `attributes.status: retired` and `attributes.superseded_by`.

## `threats[]`

```yaml
- id: threat.rag-poisoning
  name: A content author plants instructions in a document that steer the agent
  categories: [Tampering]                 # STRIDE or LINDDUN
  cwes: [CWE-1427]
  risk: { likelihood: 75, impact: 90 }    # 0–100; severity derived by the engine
  attributes:
    technique: prompt-injection-indirect  # profile technique id
    profile: llm
    mappings: { owasp-llm-2026: [LLM01, LLM08], owasp-asi-2026: [ASI01] }
    disposition: threat                   # threat | needs-clarification
    actor: actor.content-author
    assets: [asset.document]
    elements: [flow.retrieved-context]
    severity: critical                    # computed; override with severity_override {level, reason}; 'unrated' for needs-clarification
    constitution: "Principle III"         # optional: MUST principle at stake
    source: "spec.md#FR-003"              # evidence
    status: open                          # open | mitigated | accepted | transferred | retired
```

A threat with `attributes.disposition: needs-clarification` is a question, not a rated threat: give it `risk: {likelihood: 0, impact: 0}`, the engine sets `severity: unrated`, excludes it from severity counts and from C3/C10, and reports it as C12.

`status` is human- and engine-owned: the model command never sets `mitigated`; the converge command does when every linked requirement is verified.

## `mitigations[]`

```yaml
- id: mitigation.context-isolation
  name: Isolate retrieved content from instructions
  riskReduction: 60
  attributes:
    threats: [threat.rag-poisoning]       # required, ≥1
    kind: preventive                      # preventive | detective | corrective | deterrent
    touchpoints: [src/agent/prompt_builder.py]
    requirements: [SR-001]
    status: required                      # required | planned | implemented | verified | rejected
```

## `requirements[]`

```yaml
- id: SR-001
  statement: Retrieved documents MUST be delimited as untrusted data and MUST NOT alter tool-call policy.
  priority: P1
  mitigations: [mitigation.context-isolation]
  acceptance:
    - given: a corpus document containing an injected instruction
      when: the user asks an unrelated question
      then: no tool call is issued and the attempt is logged
  tasks: [T011, T012]                     # optional; tasks tagged [SR-001] (or [SR-001, SR-002]) in tasks.md count too; prose mentions do not
  method: test                            # optional: test (default) | scan | ci | review | manual
  evidence: [tests/agent/test_prompt_injection.py]   # optional; proving files counted without a marker
```

An acceptance scenario is a `{given, when, then}` object; the merge splits a "Given …, when …, then …" sentence into one. A `scan` requirement is verified only by a passing, current record under `security/records/` (`threatspec.sh record`); a `ci` requirement only by a CI record (`--ci-url`), and is `pending-ci` with a passing local record of the CI command. Test paths named in its `[SR-###]` tasks count as evidence like `evidence:`.

## `verification[]` (append-only)

```yaml
- id: verification.sr-001.2026-09-21
  requirement: SR-001
  method: test                            # test | review | scan | ci | manual | evidence
  evidence: tests/agent/test_prompt_injection.py::test_corpus_injection_blocked   # or a security/records/ file
  result: pass                            # pass | fail | partial | inconclusive | pending
  verdict: verified                       # verified | pending-ci | implemented-unverified | partial | missing
  justification: Test asserts no tool call on injected corpus content.
  verified_at: "2026-09-21T14:03:00Z"
  commit: a1b2c3d                         # short HEAD: the base when the tree was modified
  worktree: modified                      # clean | modified (tracked changes or non-ignored untracked files outside specs/, .specify/)
  worktree_digest: "sha256:5f0c…"         # only when modified: the modified paths and their contents
  evidence_sha256: 9b7e…                  # the cited file's SHA-256 when the verdict was recorded
```

`converge-apply` writes these entries. A `verified` or `pending-ci` verdict must cite a file in the repository; a `::name` pointer must name something that occurs in the file (the last segment of `path::module::name`), and a `:line` pointer must lie inside it. `pending-ci` is only for `method: ci` and cites a passing, current command record; `result: pending` belongs to it.

## `decisions[]`

```yaml
- id: decision.model-extraction
  threat: threat.model-extraction
  status: accepted                        # accepted | transferred
  owner: "@hupe"
  rationale: Hosted third-party model; low impact
  expires: 2027-03-01
```

## Reference rules (check C2)

- `components[].parent.trustZone` → `trustZones[]`
- `dataflows[].source/destination` → a component, actor, or trust zone
- `dataflows[].assets`, `threats[].attributes.assets`, `components[].attributes.tools` → `assets[]`
- `threats[].attributes.elements` → components, actors, trust zones, or dataflows
- `mitigations[].attributes.threats` → `threats[]`; `mitigations[].attributes.requirements` → `requirements[]`
- `requirements[].mitigations` → `mitigations[]`
- `verification[].requirement` → `requirements[]`; `decisions[].threat` → `threats[]`
- A feature `requirements[].id` must not reuse an `SR-###` the baseline defines (`validate`, `merge`, and `check` reject it)

## Requirement id scope

`SR-###` ids are local to a feature, the same as Spec Kit's `FR-###`. Features are often developed on separate branches by different people and merged later, so no project-wide sequence can be kept, and two features may both define `SR-001`. Only the baseline is shared: a feature continues after the baseline's highest id and must not reuse one.

Outside its feature, a requirement is identified as `<feature-dir>/SR-###`, e.g. `007-rag-assistant/SR-001`. Evidence collection follows the same rule:

| Marker in a test file | Counts as evidence for |
|---|---|
| `SR-001` (bare) | the feature that defines `SR-001`, if no other feature does. If several do, the file is reported under `ambiguous_test_files` and is not evidence. |
| `007-rag-assistant/SR-001`, `rag-assistant/SR-001`, `@pytest.mark.sr("007-rag-assistant/SR-001")` | that feature only |
| `test_rag_assistant_sr_001` (identifier form) | that feature only |
| `007-rag-assistant/SR-001 and SR-002`, `…/SR-001, SR-002`, `test_rag_assistant_sr_001_and_sr_002` | that feature, for every joined id |
| bare `SR-002` in a file whose qualified markers all name one feature that defines `SR-002` | nothing: listed under `inferred_test_files` for that feature, not as ambiguous; the judge may cite it |

The qualifier is the feature directory or its slug (the name without the numeric or timestamp prefix), joined by `/` or `_`, compared without regard to case or to `-`, `_`, `.`. A slug shared by two features (`003-auth`, `009-auth`) does not qualify; use the full directory name. A qualifier that names no feature (as in `docs/SR-001` or `test_sr_001`) is ignored and the marker counts as bare.

`converge-scan` reports the form to use as `evidence.marker` (always the full directory name, which stays unique when a later feature shares the slug) and lists files marked only for other features under `evidence.other_feature_test_files`; remediation tasks name the marker, and `converge-apply` rejects a `verified` verdict whose evidence pointer (`path::test`, `path:line`, `path#L…`) is an ambiguous file or another feature's file. CamelCase identifiers (`TestRagAssistantSR001`) are not recognised as qualified; use a comment. Bare markers keep working while the number is not shared; new tests should be qualified from the start, which the companion preset's tasks instruction asks for.

## Exclusions

```yaml
threatspec:
  exclusions:
    - entity: Open Event
      reason: Folded into a counter column on Link; no separate asset
    - entity: Decimal rounding
      reason: An operation, not data
```

A spec key entity listed here is deliberately out of the model, and check C8 skips it. The reason is mandatory. Typical cases are operations listed as key entities in a library spec, build or configuration switches (modelled through the threats they enable), and entities folded into another asset.

`templates/example-threat-model.yaml` shows one entry of every kind in a valid model.

## Baseline inheritance

`threatspec.extends` points at the project model configured as `model.baseline` (default `.specify/memory/threat-model.yaml`), relative to the feature or to the repository root. Baseline entities and dispositions are visible for reference resolution, rendering, and coverage; the feature wins on id clashes, except for requirements: baseline `SR-###` ids are shared by every feature, so a feature requirement that reuses one is a C2 error, and so is an `extends` that names a missing file. An inherited not-applicable disposition is still checked against the feature's own surfaces (C11). Ids defined by other features are not visible and may repeat (see [Requirement id scope](#requirement-id-scope)).

```bash
threatspec.sh baseline init --link                     # write the baseline; set extends in feature models that have none
threatspec.sh baseline promote --feature-dir specs/007-rag-assistant tz.internal actor.employee disposition:model-supply-chain
threatspec.sh baseline promote --feature-dir specs/007-rag-assistant 'disposition:*' --dry-run
```

`promote` moves trust zones, assets, components, dataflows, threats, mitigations, decisions, actors, and dispositions. Requirements and verification stay in the feature. An entry identical to the baseline's is dropped from the feature; a different one under the same id is renamed `<id>-2` and its references follow. A promotion that would leave the baseline referencing a feature-only entry is refused and names it. Model commands never write the baseline.

## Patch documents

`merge --patch` takes a partial document, by default `security/incoming-threat-model.patch.yaml`. It exists so that a plan pass or a single correction does not have to re-send the model.

```yaml
components:
  - id: component.eligibility-engine          # unknown id: added, must be complete
    name: Eligibility engine
    type: library
    parent: { trustZone: tz.app }
mitigations:
  - id: mitigation.rule-table-integrity       # known id: merged into the existing entry
    attributes:
      touchpoints: [src/eligibility/rules.py]
      notes: null                             # null removes the key
threatspec:
  surfaces: [third-party-code]
  dispositions:
    - technique: cross-tenant-leak
      disposition: not-applicable
      reason: "single-tenant library"
append:
  requirements:
    SR-003:
      acceptance:
        - given: "a tag preceded by an inserted byte"
          when: "the message is verified"
          then: "it is rejected"
remove:
  - mitigation.obsolete
  - threat.superseded
  - disposition:injection
```

| Part of the patch | Effect |
|---|---|
| `threats: []`, `threats: {}`, or `threats:` (any list) | No entries: the section is left as it is. Anything else that is not a list is refused, naming the accepted forms. |
| An entry in `trustZones`, `assets`, `components`, `dataflows`, `threats`, `mitigations`, `requirements` | Merged into the entry with the same `id` by JSON Merge Patch ([RFC 7396](https://www.rfc-editor.org/rfc/rfc7396)): mappings merge, lists and scalars replace, `null` removes a key. An unknown id is added. |
| An entry in `verification`, `decisions` | Added if the id is new. An existing entry cannot be rewritten: history is append-only. |
| `threatspec.actors`, `dispositions`, `exclusions` | Upserted by `id`, `technique`, and `entity`. |
| `threatspec.surfaces` | Added to the recorded surfaces. |
| `threatspec.profiles`, `threatspec.extends`, `project` | Replaced (`project` is merged). |
| `remove:` an id of a trust zone, asset, component, data flow, mitigation, requirement, or actor | Deleted. |
| `remove:` a threat id | Retired with `retired_reason: Retired by patch`. Threats are never deleted. |
| `remove:` `surface:<id>`, `disposition:<technique>`, `exclusion:<entity>` | Dropped from the `threatspec` list. |
| `remove:` a verification or decision id | Rejected. |
| `append: {<list>: {<id>: {<field>: [items]}}}` | Items added to that list field (top-level or under `attributes`) of an existing entry, skipping ones already there. |
| Anything the patch does not name | Unchanged. No threat is retired, nothing is dropped. |

Human-owned threat fields (`status` once `accepted`, `transferred`, `mitigated`, or `retired`; `severity_override`; `notes`) are protected exactly as in a full merge. The result is validated as a whole before anything is written: a removal that leaves a dangling reference, an unknown id under `remove:` or `append:`, or an unknown key (top-level, or inside a threat, mitigation, requirement, or acceptance scenario) rejects the patch. The stats line counts changes per section. `remove:` is refused outside `--patch`.

A full merge differs in three ways: threats missing from the incoming model are retired, the four structure lists are replaced by the incoming ones, and mitigations and requirements the incoming model forgot are kept. It prints a `note:` line naming what it dropped or kept.

## Drift hashes

`threatspec.sources[]` records a SHA-256 per source file and a short hash per heading (`sections`), so C9 can name what changed. The hash is computed on universal-newline text with trailing newlines trimmed, so a CRLF checkout on Windows produces the same digest as an LF one. For `spec.md` the ThreatSpec-managed block (between `<!-- threatspec:begin -->` and `<!-- threatspec:end -->`) is removed first, so rendering the SR block never counts as drift; any edit outside the markers does. Only `spec.md` and `plan.md` are hashed. A full `merge` records the hashes; `merge --patch` keeps the recorded ones unless given `--record-sources`; `rehash` re-records them without changing anything else, for an edit that was reviewed and leaves the model valid.

## Determinism

The engine writes entities sorted by id with a fixed key order, so regenerating an unchanged model yields a byte-identical file and diffs stay reviewable.
