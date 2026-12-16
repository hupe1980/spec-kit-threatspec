"""Writing and maintaining a model: merge inputs and summaries, `append:`, acceptance sentences, `fmt`,
section-level drift, task-named evidence, and the technique catalogue."""
import json

import yaml

FEATURE = "specs/007-rag-assistant"


def _cli(engine, repo, *argv):
    return engine.main(["--repo", str(repo), "--feature-dir", FEATURE, *argv])


def _model(rag_feature):
    return yaml.safe_load((rag_feature / "threat-model.yaml").read_text(encoding="utf-8"))


def _security(rag_feature):
    d = rag_feature / "security"
    d.mkdir(exist_ok=True)
    return d


def _req(model, rid):
    return {r["id"]: r for r in model["requirements"]}[rid]


def test_patch_reads_its_own_file_and_append_adds_acceptance(engine, rag_repo, rag_feature, capsys):
    sec = _security(rag_feature)
    (sec / "incoming-threat-model.yaml").write_text("not: a patch\n")  # the full-model input stays untouched
    (sec / "incoming-threat-model.patch.yaml").write_text(yaml.safe_dump({"append": {"requirements": {"SR-002": {
        "acceptance": ["Given a user at the limit, when they send one more request, then it is refused with 429"]}}}}))
    before = len(_req(_model(rag_feature), "SR-002").get("acceptance") or [])
    assert _cli(engine, rag_repo, "merge", "--patch") == 0
    acceptance = _req(_model(rag_feature), "SR-002")["acceptance"]
    assert len(acceptance) == before + 1
    assert acceptance[-1] == {"given": "a user at the limit", "when": "they send one more request",
                              "then": "it is refused with 429"}
    stats = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert stats["sections"]["requirements"]["updated"] == 1 and list(stats["sections"]) == ["requirements"]


def test_append_to_an_unknown_id_is_refused(engine, rag_repo, rag_feature, capsys):
    (_security(rag_feature) / "incoming-threat-model.patch.yaml").write_text(
        yaml.safe_dump({"append": {"requirements": {"SR-099": {"acceptance": []}}}}))
    assert _cli(engine, rag_repo, "merge", "--patch") == 1
    assert "append.requirements.SR-099 matches nothing" in capsys.readouterr().err


def test_merge_summary_counts_removed_dispositions(engine, rag_repo, rag_feature, capsys):
    (_security(rag_feature) / "incoming-threat-model.patch.yaml").write_text(
        yaml.safe_dump({"remove": ["disposition:unbounded-consumption"]}))
    assert _cli(engine, rag_repo, "merge", "--patch") == 0
    stats = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert stats["sections"]["threatspec.dispositions"]["removed"] == 1 and stats["removed"] == 1


def test_fmt_splits_sentences_and_rewrites_block_style(engine, rag_repo, rag_feature):
    path = _security(rag_feature) / "incoming-threat-model.patch.yaml"
    path.write_text('requirements: [{id: SR-002, statement: "MUST limit: 5/min", acceptance: ["Given a, when b, then c"]}]\n')
    assert _cli(engine, rag_repo, "fmt", "--check") == 1
    assert _cli(engine, rag_repo, "fmt") == 0
    doc = yaml.safe_load(path.read_text())
    assert doc["requirements"][0]["acceptance"] == [{"given": "a", "when": "b", "then": "c"}]
    assert "{" not in path.read_text() and _cli(engine, rag_repo, "fmt", "--check") == 0


def test_c9_names_changed_sections_and_recommends_rehash_for_wording(engine, rag_repo, rag_feature):
    assert _cli(engine, rag_repo, "rehash") == 0  # records section hashes
    spec = rag_feature / "spec.md"
    text = spec.read_text(encoding="utf-8")
    assert "## Requirements" in text or "Functional Requirements" in text
    head, sep, tail = text.partition("### Functional Requirements")
    spec.write_text(head + sep + "\n\n- **FR-099**: Reworded.\n" + tail, encoding="utf-8")
    findings, _ = engine.run_checks(engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo))
    (c9,) = [f for f in findings if f.check == "C9"]
    assert "Functional Requirements" in c9.summary
    assert f"threatspec.sh rehash --feature-dir {FEATURE}" in c9.recommendation and "Only wording" in c9.recommendation


def test_c9_for_key_entities_asks_for_the_model_command(engine, rag_repo, rag_feature):
    assert _cli(engine, rag_repo, "rehash") == 0
    spec = rag_feature / "spec.md"
    spec.write_text(spec.read_text(encoding="utf-8").replace("### Key Entities", "### Key Entities\n\n- **Invoice**: new"),
                    encoding="utf-8")
    findings, _ = engine.run_checks(engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo))
    (c9,) = [f for f in findings if f.check == "C9"]
    assert "Key Entities" in c9.summary and c9.recommendation.startswith("Re-run the model command")


def test_task_named_test_path_and_requirement_evidence_count(engine, rag_repo, rag_feature):
    cfg = engine.load_config(rag_repo)
    cfg["verification"] = {**(cfg.get("verification") or {}), "evidence_markers": []}  # no ids in code
    (rag_repo / "tests" / "api").mkdir()
    (rag_repo / "tests" / "api" / "test_limits.py").write_text("def test_limit(): pass\n")
    tasks = rag_feature / "tasks.md"
    tasks.write_text(tasks.read_text(encoding="utf-8").replace(
        "in src/api/routes.py", "in src/api/routes.py, covered by `tests/api/test_limits.py::test_limit`"), encoding="utf-8")
    model = _model(rag_feature)
    _req(model, "SR-003")["evidence"] = ["tests/agent/test_prompt_injection.py"]
    (rag_feature / "threat-model.yaml").write_text(yaml.safe_dump(model, sort_keys=False))
    scan = engine.converge_scan(engine.Paths(rag_repo, rag_feature), cfg)
    ev = {r["id"]: r["evidence"] for r in scan["requirements"]}
    assert ev["SR-002"]["test_files"] == ["tests/api/test_limits.py"]
    assert ev["SR-002"]["named"] == [{"path": "tests/api/test_limits.py", "by": ["task T013"], "exists": True}]
    assert ev["SR-003"]["test_files"] == ["tests/agent/test_prompt_injection.py"]
    assert ev["SR-001"]["test_files"] == ["tests/agent/test_prompt_injection.py"]  # T012 names it


def test_catalogue_has_the_new_technique_cwes_and_hints(engine, capsys):
    assert engine.main(["techniques", "--profiles", "stride", "--format", "json"]) == 0
    techs = {t["id"]: t for t in json.loads(capsys.readouterr().out)["profiles"][0]["techniques"]}
    t = techs["integrity-check-mistaken-for-authentication"]
    assert t["category"] == "Spoofing" and t["surfaces"] == [] and t["cwes"] == ["CWE-290", "CWE-345"]
    assert any("length" in h for h in t["hints"])
    assert {"CWE-117", "CWE-150"} <= set(techs["injection"]["cwes"])
    assert engine.main(["techniques", "--profiles", "stride"]) == 0
    assert "### Check hints" in capsys.readouterr().out


def test_named_evidence_ignores_fixtures_docs_and_paths_outside(engine, rag_repo, rag_feature):
    req = {"id": "SR-002", "mitigations": [], "tasks": ["T013"]}
    tasks = [{"id": "T013", "done": False, "srs": ["SR-002"], "mentions": [],
              "text": "see tests/fixtures/payload.json, docs/tests/x.md, ../outside/tests/a.py and tests\\unit\\test_a.py"}]
    named = engine.named_evidence(rag_repo, req, tasks, engine.load_config(rag_repo))
    assert list(named) == ["tests/unit/test_a.py"]


def test_named_evidence_in_a_nested_test_dir(engine, rag_repo, rag_feature):
    """A `test_dirs` entry is a path from the repository root, so monorepo layouts (`backend/tests`) work."""
    req = {"id": "SR-002", "mitigations": [], "tasks": ["T013"]}
    tasks = [{"id": "T013", "done": False, "srs": ["SR-002"], "mentions": [],
              "text": "Test in backend/tests/auth_cases.py, not backend/src/auth.py or other/backend/tests/cases.py"}]
    cfg = {"verification": {"test_dirs": ["backend/tests", "./web/e2e/"]}}
    assert list(engine.named_evidence(rag_repo, req, tasks, cfg)) == ["backend/tests/auth_cases.py"]
    tasks[0]["text"] = "Test in web/e2e/login.ts and tests/cases.py"
    assert list(engine.named_evidence(rag_repo, req, tasks, cfg)) == ["web/e2e/login.ts"]
    # a colocated test file counts wherever it lives
    tasks[0]["text"] = "Test in src/components/Panel.test.ts and pkg/auth_test.go, not src/components/Panel.ts"
    assert sorted(engine.named_evidence(rag_repo, req, tasks, cfg)) == ["pkg/auth_test.go", "src/components/Panel.test.ts"]


def test_sentence_with_then_inside_a_clause_splits_on_the_commas(engine):
    doc = {"requirements": [{"id": "SR-001", "acceptance": [
        "Given a session, when the user logs in and then logs out, then the token is revoked"]}]}
    (ac,) = engine.normalize_acceptance(doc)["requirements"][0]["acceptance"]
    assert ac == {"given": "a session", "when": "the user logs in and then logs out", "then": "the token is revoked"}


def test_append_routes_fields_by_schema(engine, rag_repo, rag_feature):
    model = _model(rag_feature)
    comp = model["components"][0]["id"]
    threat = model["threats"][0]["id"]
    asset = model["assets"][0]["id"]
    out, _, errors = engine.apply_patch(model, {"append": {
        "components": {comp: {"threats": [{"threat": threat}]}},
        "threats": {threat: {"assets": [asset]}},
        "mitigations": {"mitigation.rate-limit-ask": {"touchpoints": ["src/api/limits.py"]}}}})
    assert not errors
    c = {x["id"]: x for x in out["components"]}[comp]
    assert {"threat": threat} in c["threats"] and "threats" not in (c.get("attributes") or {})
    t = {x["id"]: x for x in out["threats"]}[threat]
    assert asset in t["attributes"]["assets"] and "assets" not in t
    m = {x["id"]: x for x in out["mitigations"]}["mitigation.rate-limit-ask"]
    assert "src/api/limits.py" in m["attributes"]["touchpoints"]
    _, _, errors = engine.apply_patch(model, {"append": {"threats": {threat: {"bogus": [1]}}}})
    assert errors and "not a field of threats" in errors[0]
