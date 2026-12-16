---
description: "Generate an actionable, dependency-ordered tasks.md for the feature based on available design artifacts, with every SR-### security requirement tagged on its tasks."
strategy: append
---

## ThreatSpec: Security Requirements

If `spec.md` contains a `### Security Requirements` section (between `<!-- threatspec:begin -->` and `<!-- threatspec:end -->`) or `FEATURE_DIR/threat-model.yaml` exists, treat every `SR-###` there as a requirement that needs buildable work:

- Generate at least one task per `SR-###` that implements the mitigation at the touchpoints named in `threat-model.yaml` (`mitigations[].attributes.touchpoints`), and one test task that implements its Given/When/Then acceptance scenario, tagged `[SR-###]` as well (check C5 reports a `method: test` requirement whose tagged tasks include no test task). For a `method: scan` or `ci` requirement, the proof task runs the check and records it (`threatspec.sh record --requirement SR-### -- <command>`); a `ci` requirement then stays `pending-ci` until the CI run after the push is recorded. The test task names the test file path, and tells the implementer to reference the requirement in the test with the feature-qualified marker `<feature-dir>/SR-###` (e.g. `007-rag-assistant/SR-003` in a comment or `@pytest.mark.sr("007-rag-assistant/SR-003")`; in a test name, `test_rag_assistant_sr_003`). SR ids are feature-local, so a bare `SR-003` stops counting as evidence once another feature defines the same number. If `verification.evidence_markers` in `.specify/extensions/threatspec/threatspec-config.yml` is `[]`, or is unset while git ignores `specs/` (`threatspec.sh config show` prints the effective `evidence_markers`), the project keeps planning ids out of tracked files: name the requirement and the test path in the task only, not in the test; the path in the task is the evidence link.
- Tag those tasks with `[SR-###]` immediately after the story tag (a task serving several requirements uses one tag with a comma list, `[SR-001, SR-003]`); only bracket tags count, a prose mention such as "SR-001 through SR-016" links nothing, e.g. `- [ ] T031 [P] [US1] [SR-003] Delimit retrieved documents as untrusted in src/agent/prompt_builder.py`.
- Place security tasks in the phase of the user story they protect; put cross-cutting ones (rate limiting, logging, secrets) in the Foundational phase.
- Do not invent `SR-###` ids; use only those present in the spec or model. If a security requirement cannot be mapped to any story, add it to the Foundational phase and say so in the completion report.
