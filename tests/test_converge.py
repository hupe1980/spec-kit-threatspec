import json
from pathlib import Path

import pytest
import yaml


def test_converge_scan_finds_tasks_and_evidence(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    data = engine.converge_scan(paths, engine.load_config(rag_repo))
    assert data["config"]["verification"]["test_command"] == ""
    assert data["config"]["config_file"].endswith("threatspec-config.yml")
    by_id = {r["id"]: r for r in data["requirements"]}
    assert by_id["SR-001"]["all_tasks_done"] is True
    assert "tests/agent/test_prompt_injection.py" in by_id["SR-001"]["evidence"]["test_files"]
    assert by_id["SR-001"]["evidence"]["touchpoints"][0]["exists"] is True
    assert by_id["SR-002"]["all_tasks_done"] is False
    assert by_id["SR-002"]["evidence"]["test_files"] == []


def test_evidence_scan_skips_caches_and_binaries(engine, rag_repo):
    cache = rag_repo / "tests" / "agent" / "__pycache__"
    cache.mkdir(exist_ok=True)
    (cache / "test_prompt_injection.cpython-313.pyc").write_text("SR-001 SR-", encoding="utf-8")
    (rag_repo / "tests" / "agent" / "notes.pdf").write_text("SR-001 SR-", encoding="utf-8")
    (rag_repo / "tests" / ".hidden").mkdir()
    (rag_repo / "tests" / ".hidden" / "x.py").write_text("SR-001 SR-", encoding="utf-8")
    ev = engine.find_evidence(rag_repo, "SR-001", engine.load_config(rag_repo), [])
    assert ev["test_files"] == ["tests/agent/test_prompt_injection.py"]


def test_evidence_scan_accepts_id_spellings(engine, rag_repo):
    (rag_repo / "tests" / "agent" / "test_underscore.py").write_text("def test_sr_001_blocks(): pass\n", encoding="utf-8")
    (rag_repo / "tests" / "agent" / "test_compact.py").write_text("# covers SR001\n", encoding="utf-8")
    (rag_repo / "tests" / "agent" / "test_other.py").write_text("# covers SR-0010 only\n", encoding="utf-8")
    ev = engine.find_evidence(rag_repo, "SR-001", engine.load_config(rag_repo), [])
    assert ev["test_files"] == ["tests/agent/test_compact.py", "tests/agent/test_prompt_injection.py",
                                "tests/agent/test_underscore.py"]


def test_converge_only_scope_carries_previous_verdicts_forward(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    cfg = engine.load_config(rag_repo)
    vf = rag_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(parents=True)
    # run 1: judge everything
    vf.write_text(yaml.safe_dump({"verdicts": [
        {"requirement": "SR-001", "verdict": "verified", "method": "test", "evidence": "tests/a.py::t", "result": "pass"},
        {"requirement": "SR-002", "verdict": "missing", "method": "review", "evidence": "none", "result": "fail"},
        {"requirement": "SR-003", "verdict": "verified", "method": "test", "evidence": "tests/b.py::t", "result": "pass"},
    ]}), encoding="utf-8")
    engine.converge_apply(paths, cfg, vf, commit="c1")
    # run 2: only SR-002 re-judged; SR-001/SR-003 must keep 'verified', no new history for them
    vf.write_text(yaml.safe_dump({"verdicts": [
        {"requirement": "SR-002", "verdict": "verified", "method": "test", "evidence": "tests/c.py::t", "result": "pass"},
    ]}), encoding="utf-8")
    summary = engine.converge_apply(paths, cfg, vf, commit="c2", only=["SR-002"])
    assert summary["requirements"]["verified"] == ["SR-001", "SR-002", "SR-003"]
    model = engine.load_model(paths.model)
    assert len(model["verification"]) == 4
    assert summary["verdicts"]["SR-001"]["evidence"] == "tests/a.py::t"
    # a verdict outside --only scope is rejected
    import pytest
    vf.write_text(yaml.safe_dump({"verdicts": [{"requirement": "SR-001", "verdict": "missing", "evidence": "none"}]}), encoding="utf-8")
    with pytest.raises(SystemExit):
        engine.converge_apply(paths, cfg, vf, commit="c3", only=["SR-002"])


def test_converge_apply_records_and_appends_tasks(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    cfg = engine.load_config(rag_repo)
    verdicts = {"verdicts": [
        {"requirement": "SR-001", "verdict": "verified", "method": "test",
         "evidence": "tests/agent/test_prompt_injection.py::test_corpus_injection_blocked", "result": "pass",
         "justification": "Test asserts no tool call on injected corpus content."},
        {"requirement": "SR-003", "verdict": "implemented-unverified", "method": "review",
         "evidence": "src/agent/tools.py:12", "justification": "Confirmation gate present, no test."},
    ]}
    vf = rag_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(parents=True)
    vf.write_text(yaml.safe_dump(verdicts), encoding="utf-8")
    tasks_before = paths.tasks.read_text(encoding="utf-8")

    summary = engine.converge_apply(paths, cfg, vf, commit="abc1234")

    assert summary["status"] == "NOT CONVERGED"
    assert summary["requirements"]["verified"] == ["SR-001"]
    assert summary["requirements"]["missing"] == ["SR-002"]  # no verdict supplied → missing
    assert summary["requirements"]["implemented_unverified"] == ["SR-003"]
    assert summary["threats"]["open_blocking"] == ["threat.rag-poisoning"]  # SR-003 also mitigates it and is unverified
    assert summary["drift"] == []
    by_req = {v["requirement"]: v for v in engine.load_model(paths.model)["verification"]}
    assert by_req["SR-003"]["result"] == "inconclusive"  # default result for implemented-unverified

    model = engine.load_model(paths.model)
    assert len(model["verification"]) == 2
    assert all(v["commit"] == "abc1234" for v in model["verification"])

    tasks_after = paths.tasks.read_text(encoding="utf-8")
    assert tasks_after.startswith(tasks_before)  # append-only
    assert "## Phase 4: Security Convergence" in tasks_after
    assert "[SR-002]" in tasks_after and "[SR-003]" in tasks_after
    assert "T022" in tasks_after  # continues numbering after T021
    assert (rag_feature / "security" / "convergence-report.json").exists()
    assert (rag_feature / "security" / "convergence-report.md").exists()


def test_converge_apply_converges_when_everything_verified(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    cfg = engine.load_config(rag_repo)
    model = engine.load_model(paths.model)
    model["threatspec"]["sources"] = engine.sources_for(paths)
    paths.model.write_text(engine.dump_yaml(model), encoding="utf-8")
    verdicts = {"verdicts": [
        {"requirement": rid, "verdict": "verified", "method": "test", "evidence": "tests/x.py::t", "result": "pass",
         "justification": "ok"} for rid in ("SR-001", "SR-002", "SR-003")]}
    vf = rag_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(parents=True)
    vf.write_text(yaml.safe_dump(verdicts), encoding="utf-8")
    tasks_before = paths.tasks.read_text(encoding="utf-8")
    summary = engine.converge_apply(paths, cfg, vf, commit="abc1234")
    assert summary["status"] == "CONVERGED"
    assert paths.tasks.read_text(encoding="utf-8") == tasks_before  # byte-for-byte unchanged
    model = engine.load_model(paths.model)
    statuses = {t["id"]: t["attributes"]["status"] for t in model["threats"]}
    assert statuses["threat.rag-poisoning"] == "mitigated"
    assert statuses["threat.model-extraction"] == "accepted"


def test_verified_without_evidence_is_rejected(engine, rag_repo, rag_feature):
    import pytest
    paths = engine.Paths(rag_repo, rag_feature)
    vf = rag_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(parents=True)
    vf.write_text(yaml.safe_dump({"verdicts": [{"requirement": "SR-001", "verdict": "verified"}]}), encoding="utf-8")
    with pytest.raises(SystemExit):
        engine.converge_apply(paths, engine.load_config(rag_repo), vf, commit="x")


def test_render_writes_markdown_and_sr_block(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    cfg = engine.load_config(rag_repo)
    model = engine.load_model(paths.model)
    md = engine.render_markdown(model, model, paths, cfg)
    assert "```mermaid" in md and "threat.rag-poisoning" in md and "### SR-001" in md
    action = engine.upsert_sr_block(paths.spec, engine.sr_block(model))
    spec = paths.spec.read_text(encoding="utf-8")
    assert action == "inserted"
    assert spec.index(engine.BEGIN_MARK) < spec.index("## Success Criteria")
    assert "**SR-002**" in spec
    # second run updates in place, nothing outside the markers changes
    action = engine.upsert_sr_block(paths.spec, engine.sr_block(model))
    assert action == "updated"
    assert spec == paths.spec.read_text(encoding="utf-8")


def test_merge_preserves_human_fields_and_retires(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    existing = engine.load_model(paths.model)
    incoming = json.loads(json.dumps(existing))
    incoming["threats"] = [t for t in incoming["threats"] if t["id"] != "threat.inference-exhaustion"]
    incoming["threats"][0]["attributes"].pop("status")  # LLM forgot status
    incoming["threats"][0]["risk"] = {"likelihood": 90, "impact": 95}
    incoming["threats"].append({"id": "threat.new", "name": "New", "categories": ["Spoofing"],
                                "risk": {"likelihood": 10, "impact": 10}, "attributes": {}})
    profiles = engine.load_profiles(["stride"])
    merged, stats = engine.merge_models(existing, incoming, paths, profiles)
    by_id = {t["id"]: t for t in merged["threats"]}
    assert by_id["threat.inference-exhaustion"]["attributes"]["status"] == "retired"
    assert by_id["threat.model-extraction"]["attributes"]["status"] == "accepted"
    assert by_id["threat.new"]["attributes"]["status"] == "open" and by_id["threat.new"]["attributes"]["severity"] == "low"
    assert by_id["threat.rag-poisoning"]["attributes"]["severity"] == "critical"
    assert stats["added"] == 1 and stats["retired"] == 1
    assert merged["decisions"] == existing["decisions"]
    assert merged["threatspec"]["sources"], "sources must be hashed on merge"


def test_unhashed_sources_block_convergence(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    cfg = engine.load_config(rag_repo)
    model = engine.load_model(paths.model)
    model["threatspec"]["sources"] = []
    paths.model.write_text(engine.dump_yaml(model), encoding="utf-8")
    vf = rag_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(parents=True)
    vf.write_text(yaml.safe_dump({"verdicts": [
        {"requirement": rid, "verdict": "verified", "method": "test", "evidence": "tests/x.py::t", "result": "pass"}
        for rid in ("SR-001", "SR-002", "SR-003")]}), encoding="utf-8")
    summary = engine.converge_apply(paths, cfg, vf, commit="x")
    assert summary["status"] == "NOT CONVERGED"
    assert all(d["never_hashed"] for d in summary["drift_details"]) and summary["drift"]


def test_converge_apply_is_idempotent_when_not_converged(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    cfg = engine.load_config(rag_repo)
    vf = rag_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(parents=True)
    vf.write_text(yaml.safe_dump({"verdicts": [
        {"requirement": "SR-001", "verdict": "verified", "method": "test", "evidence": "tests/a.py::t", "result": "pass"},
        {"requirement": "SR-002", "verdict": "missing", "method": "review", "evidence": "none", "result": "fail"},
        {"requirement": "SR-003", "verdict": "verified", "method": "test", "evidence": "tests/b.py::t", "result": "pass"},
    ]}), encoding="utf-8")
    first = engine.converge_apply(paths, cfg, vf, commit="c1")
    after_first = paths.tasks.read_text(encoding="utf-8")
    assert first["appended_tasks"] == ["T022"] and "[SR-002]" in after_first
    second = engine.converge_apply(paths, cfg, vf, commit="c2")
    assert second["appended_tasks"] == []
    assert second["already_open_tasks_for"] == ["SR-002"]
    assert paths.tasks.read_text(encoding="utf-8") == after_first  # no duplicate phase, no duplicate task
    assert after_first.count("## Phase 4: Security Convergence") == 1
    # once the task is checked off but the SR is still unverified, a fresh task is warranted
    paths.tasks.write_text(after_first.replace("- [ ] T022 [SR-002]", "- [x] T022 [SR-002]"), encoding="utf-8")
    third = engine.converge_apply(paths, cfg, vf, commit="c3")
    assert third["appended_tasks"] == ["T023"]


def test_task_linking_requires_bracket_tags(engine, rag_repo, rag_feature):
    tasks = rag_feature / "tasks.md"
    tasks.write_text(tasks.read_text(encoding="utf-8") + "\n- [ ] T030 One module for each of SR-001 through SR-003\n"
                     "- [ ] T031 [US1] [SR-001, SR-003] Shared helper for both\n", encoding="utf-8")
    parsed = {t["id"]: t for t in engine.parse_tasks(tasks)}
    assert parsed["T030"]["srs"] == [] and parsed["T030"]["mentions"] == ["SR-001", "SR-003"]
    assert parsed["T031"]["srs"] == ["SR-001", "SR-003"]
    cov = engine.coverage(engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo))
    reqs = {r["id"]: r for r in cov["requirements"]}
    assert "T030" not in " ".join(reqs["SR-001"]["tasks"]) and "T031" in " ".join(reqs["SR-001"]["tasks"])


def _converge_with_decision(engine, rag_repo, rag_feature, threat, expires, verified):
    paths = engine.Paths(rag_repo, rag_feature)
    cfg = engine.load_config(rag_repo)
    model = engine.load_model(paths.model)
    model["threatspec"]["sources"] = engine.sources_for(paths)
    model["decisions"].append({"id": "decision.extra", "threat": threat, "status": "accepted", "owner": "@sec",
                               "rationale": "accepted for this release", "expires": expires})
    paths.model.write_text(engine.dump_yaml(model), encoding="utf-8")
    vf = rag_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(parents=True)
    vf.write_text(yaml.safe_dump({"verdicts": [
        {"requirement": rid, "verdict": "verified", "method": "test", "evidence": "tests/x.py::t", "result": "pass"}
        for rid in verified]}), encoding="utf-8")
    tasks_before = paths.tasks.read_text(encoding="utf-8")
    return engine.converge_apply(paths, cfg, vf, commit="x"), paths, tasks_before


def test_unverified_requirement_covered_by_decision_does_not_block(engine, rag_repo, rag_feature):
    # SR-002 only mitigates threat.inference-exhaustion; accepting that risk covers SR-002.
    summary, paths, tasks_before = _converge_with_decision(
        engine, rag_repo, rag_feature, "threat.inference-exhaustion", "2099-01-01", ("SR-001", "SR-003"))
    assert summary["status"] == "CONVERGED"
    assert summary["requirements"]["risk_accepted"] == ["SR-002"]
    assert summary["requirements"]["missing"] == ["SR-002"]  # the verdict itself is still reported honestly
    assert summary["appended_tasks"] == []
    assert paths.tasks.read_text(encoding="utf-8") == tasks_before


def test_partial_decision_coverage_still_blocks(engine, rag_repo, rag_feature):
    # SR-003 mitigates threat.unconfirmed-ticket AND threat.rag-poisoning; accepting only one is not enough.
    summary, _, _ = _converge_with_decision(
        engine, rag_repo, rag_feature, "threat.unconfirmed-ticket", "2099-01-01", ("SR-001", "SR-002"))
    assert summary["status"] == "NOT CONVERGED"
    assert summary["requirements"]["risk_accepted"] == []
    assert summary["appended_tasks"]


def test_expired_decision_does_not_cover_requirement(engine, rag_repo, rag_feature):
    summary, _, _ = _converge_with_decision(
        engine, rag_repo, rag_feature, "threat.inference-exhaustion", "2000-01-01", ("SR-001", "SR-003"))
    assert summary["status"] == "NOT CONVERGED"
    assert summary["requirements"]["risk_accepted"] == []
    assert "decision.extra" in summary["expired_decisions"]


def test_converge_apply_handles_suffixed_task_ids(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    paths.tasks.write_text(paths.tasks.read_text(encoding="utf-8").replace(
        "- [x] T021", "- [ ] **T021a** [SR-002] Inserted task\n- [x] T021"), encoding="utf-8")
    vf = rag_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(parents=True)
    vf.write_text(yaml.safe_dump({"verdicts": []}), encoding="utf-8")
    summary = engine.converge_apply(paths, engine.load_config(rag_repo), vf, commit="abc1234")
    assert summary["appended_tasks"][0] == "T022"  # T021a counts as 21


def test_converge_apply_leaves_model_untouched_when_task_append_fails(engine, rag_repo, rag_feature, monkeypatch):
    paths = engine.Paths(rag_repo, rag_feature)
    before = paths.model.read_text(encoding="utf-8")
    vf = rag_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(parents=True)
    vf.write_text(yaml.safe_dump({"verdicts": []}), encoding="utf-8")

    def boom(*_a, **_k):
        raise RuntimeError("boom")
    monkeypatch.setattr(engine, "next_task_id", boom)
    try:
        engine.converge_apply(paths, engine.load_config(rag_repo), vf, commit="abc1234")
    except RuntimeError:
        pass
    assert paths.model.read_text(encoding="utf-8") == before


def _sibling_feature_with(rag_repo, rid, name="008-billing"):
    """A second feature that reuses `rid`: SR ids are feature-local, so this is legitimate. The fixture's task
    T012 names the shared test file, which would make it this feature's evidence; drop that, so the marker decides."""
    tasks = rag_repo / "specs" / "007-rag-assistant" / "tasks.md"
    tasks.write_text(tasks.read_text(encoding="utf-8").replace(" in tests/agent/test_prompt_injection.py", ""),
                     encoding="utf-8")
    d = rag_repo / "specs" / name
    d.mkdir(parents=True)
    (d / "threat-model.yaml").write_text(yaml.safe_dump({"requirements": [{"id": rid, "statement": "x"}]}),
                                         encoding="utf-8")
    return d


def test_bare_marker_is_ambiguous_when_another_feature_defines_the_id(engine, rag_repo, rag_feature):
    _sibling_feature_with(rag_repo, "SR-001")
    data = engine.converge_scan(engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo))
    ev = {r["id"]: r for r in data["requirements"]}["SR-001"]["evidence"]
    assert ev["test_files"] == []
    assert ev["ambiguous_test_files"] == [{"path": "tests/agent/test_prompt_injection.py",
                                           "also_defined_in": ["008-billing"]}]


def test_qualified_marker_counts_only_for_the_named_feature(engine, rag_repo, rag_feature):
    billing = _sibling_feature_with(rag_repo, "SR-001")
    t = rag_repo / "tests" / "agent"
    (t / "test_ours_slug.py").write_text("# rag-assistant/SR-001\n", encoding="utf-8")
    (t / "test_ours_dir.py").write_text("# 007-RAG-assistant/sr_001\n", encoding="utf-8")
    (t / "test_theirs.py").write_text("# billing/SR-001\n", encoding="utf-8")
    cfg = engine.load_config(rag_repo)
    ours = engine.converge_scan(engine.Paths(rag_repo, rag_feature), cfg)
    ev = {r["id"]: r for r in ours["requirements"]}["SR-001"]["evidence"]
    assert ev["test_files"] == ["tests/agent/test_ours_dir.py", "tests/agent/test_ours_slug.py"]
    assert [a["path"] for a in ev["ambiguous_test_files"]] == ["tests/agent/test_prompt_injection.py"]
    theirs = engine.find_evidence(rag_repo, "SR-001", cfg, [], feature=billing.name,
                                  other_features=engine.features_defining(rag_repo, "SR-001", exclude=billing))
    assert theirs["test_files"] == ["tests/agent/test_theirs.py"]


def test_path_before_marker_is_not_a_feature_qualifier(engine, rag_repo, rag_feature):
    (rag_repo / "tests" / "agent" / "test_path.py").write_text("# see docs/SR-001\n", encoding="utf-8")
    ev = engine.find_evidence(rag_repo, "SR-001", engine.load_config(rag_repo), [], feature=rag_feature.name)
    assert "tests/agent/test_path.py" in ev["test_files"]


def test_unrelated_sibling_ids_do_not_affect_evidence(engine, rag_repo, rag_feature):
    _sibling_feature_with(rag_repo, "SR-042")
    data = engine.converge_scan(engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo))
    ev = {r["id"]: r for r in data["requirements"]}["SR-001"]["evidence"]
    assert ev["test_files"] == ["tests/agent/test_prompt_injection.py"] and ev["ambiguous_test_files"] == []


def test_identifier_form_qualifier_and_longest_alias(engine, rag_repo, rag_feature):
    _sibling_feature_with(rag_repo, "SR-001")
    _sibling_feature_with(rag_repo, "SR-001", name="009-assistant")
    t = rag_repo / "tests" / "agent"
    (t / "test_ident.py").write_text("def test_rag_assistant_sr_001(): pass\n", encoding="utf-8")
    (t / "test_short.py").write_text("def test_assistant_sr_001(): pass\n", encoding="utf-8")
    ev = engine.find_evidence(rag_repo, "SR-001", engine.load_config(rag_repo), [], feature=rag_feature.name,
                              other_features=["008-billing", "009-assistant"])
    assert ev["test_files"] == ["tests/agent/test_ident.py"]
    assert ev["marker"] == "007-rag-assistant/SR-001"


def test_shared_slug_needs_the_full_directory_name(engine, rag_repo, rag_feature):
    other = _sibling_feature_with(rag_repo, "SR-001", name="012-rag-assistant")
    t = rag_repo / "tests" / "agent"
    (t / "test_slug.py").write_text("# rag-assistant/SR-001\n", encoding="utf-8")
    (t / "test_full.py").write_text("# 007-rag-assistant/SR-001\n", encoding="utf-8")
    ev = engine.find_evidence(rag_repo, "SR-001", engine.load_config(rag_repo), [], feature=rag_feature.name,
                              other_features=[other.name])
    assert ev["test_files"] == ["tests/agent/test_full.py"]
    assert {a["path"] for a in ev["ambiguous_test_files"]} == {"tests/agent/test_prompt_injection.py",
                                                               "tests/agent/test_slug.py"}
    assert ev["marker"] == "007-rag-assistant/SR-001"


def test_timestamp_prefixed_feature_slug(engine):
    assert engine.feature_slug("20261118-153000-rag-assistant") == "rag-assistant"
    assert engine.feature_slug("007-rag-assistant") == "rag-assistant"


def test_converge_apply_rejects_ambiguous_evidence(engine, rag_repo, rag_feature):
    _sibling_feature_with(rag_repo, "SR-001")
    paths, cfg = engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo)
    vf = rag_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(parents=True)
    vf.write_text(yaml.safe_dump({"verdicts": [{"requirement": "SR-001", "verdict": "verified", "method": "test",
                                                "evidence": "tests/agent/test_prompt_injection.py::test_x"}]}),
                  encoding="utf-8")
    import pytest
    with pytest.raises(SystemExit, match="qualify it as 007-rag-assistant/SR-001"):
        engine.converge_apply(paths, cfg, vf, commit="c1", only=["SR-001"])


def test_remediation_task_names_the_qualified_marker(engine, rag_repo, rag_feature):
    paths, cfg = engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo)
    vf = rag_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(parents=True)
    vf.write_text(yaml.safe_dump({"verdicts": [{"requirement": "SR-002", "verdict": "implemented-unverified",
                                                "method": "review", "evidence": "src/x.py:1"}]}), encoding="utf-8")
    engine.converge_apply(paths, cfg, vf, commit="c1", only=["SR-002"])
    assert "mark its test `007-rag-assistant/SR-002`" in (rag_feature / "tasks.md").read_text(encoding="utf-8")


def test_evidence_path_normalises_pointer_forms(engine):
    for ptr in ("tests/a.py::test_x", "tests/a.py:12", "./tests/a.py#L12", "tests\\a.py", " tests/a.py "):
        assert engine.evidence_path(ptr) == "tests/a.py"


def test_converge_apply_rejects_other_features_test_and_line_pointers(engine, rag_repo, rag_feature):
    import pytest
    _sibling_feature_with(rag_repo, "SR-001")
    (rag_repo / "tests" / "agent" / "test_billing.py").write_text("# billing/SR-001\n", encoding="utf-8")
    paths, cfg = engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo)
    vf = rag_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(parents=True)
    for ptr, msg in (("./tests/agent/test_billing.py:3", "marked for 008-billing"),
                     ("tests/agent/test_prompt_injection.py:5", "qualify it as 007-rag-assistant/SR-001")):
        vf.write_text(yaml.safe_dump({"verdicts": [{"requirement": "SR-001", "verdict": "verified",
                                                    "method": "test", "evidence": ptr}]}), encoding="utf-8")
        with pytest.raises(SystemExit, match=msg):
            engine.converge_apply(paths, cfg, vf, commit="c1", only=["SR-001"])


# --------------------------------------------------------------------------- merge --patch, rehash, techniques

def _cli(engine, rag_repo, *argv):
    return engine.main(["--repo", str(rag_repo), "--feature-dir", "specs/007-rag-assistant", *argv])


def _write_patch(rag_feature, patch):
    path = rag_feature / "security" / "incoming-threat-model.yaml"
    path.parent.mkdir(exist_ok=True)
    path.write_text(yaml.safe_dump(patch, sort_keys=False), encoding="utf-8")
    return str(path)


def test_merge_patch_touches_only_listed_entries(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    before = engine.load_model(paths.model)
    mit = before["mitigations"][0]
    patch = {"mitigations": [{"id": mit["id"], "attributes": {"touchpoints": ["src/new/place.py"]}}],
             "threatspec": {"surfaces": ["third-party-code"]}}
    assert _cli(engine, rag_repo, "merge", "--patch", "--incoming", _write_patch(rag_feature, patch)) == 0
    after = engine.load_model(paths.model)
    by_id = {m["id"]: m for m in after["mitigations"]}
    assert by_id[mit["id"]]["attributes"]["touchpoints"] == ["src/new/place.py"]
    assert by_id[mit["id"]]["attributes"]["threats"] == mit["attributes"]["threats"], "unlisted keys survive"
    assert "third-party-code" in after["threatspec"]["surfaces"]
    assert set(before["threatspec"]["surfaces"]) <= set(after["threatspec"]["surfaces"])
    for key in ("trustZones", "assets", "components", "dataflows", "requirements", "verification", "decisions"):
        by = lambda items: sorted(items, key=lambda i: i["id"])
        assert by(after[key]) == by(before[key]), f"{key} must be untouched by an unrelated patch"
    statuses = lambda m: {t["id"]: t["attributes"]["status"] for t in m["threats"]}
    assert statuses(after) == statuses(before), "a patch retires nothing it does not name"


def test_merge_patch_null_removes_a_key_and_unknown_id_adds(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    before = engine.load_model(paths.model)
    comp = before["components"][0]
    patch = {"components": [{"id": comp["id"], "description": None},
                            {"id": "component.new-thing", "name": "New thing", "type": "service",
                             "parent": comp["parent"]}]}
    assert _cli(engine, rag_repo, "merge", "--patch", "--incoming", _write_patch(rag_feature, patch)) == 0
    after = {c["id"]: c for c in engine.load_model(paths.model)["components"]}
    assert "description" not in after[comp["id"]] and after[comp["id"]]["name"] == comp["name"]
    assert "component.new-thing" in after and len(after) == len(before["components"]) + 1


def test_merge_stats_cover_every_entity_kind(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    existing = engine.load_model(paths.model)
    patch = {"mitigations": [{"id": existing["mitigations"][0]["id"], "attributes": {"touchpoints": ["src/x.py"]}}],
             "assets": [{"id": "asset.new", "name": "New", "risk": {"confidentiality": 1, "integrity": 1, "availability": 1}}]}
    incoming, removed, errors = engine.apply_patch(existing, patch)
    assert not errors and not removed
    _, stats = engine.merge_models(existing, incoming, paths, engine.load_profiles(["stride", "llm", "agent"]))
    assert (stats["added"], stats["updated"], stats["retired"], stats["removed"]) == (1, 1, 0, 0)


def test_merge_patch_remove_retires_threats_and_deletes_the_rest(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    model = engine.load_model(paths.model)
    model["threats"].append({"id": "threat.scratch", "name": "Scratch", "categories": ["Tampering"],
                             "risk": {"likelihood": 10, "impact": 10}, "attributes": {"status": "open"}})
    model["mitigations"].append({"id": "mitigation.scratch", "name": "Scratch", "riskReduction": 10,
                                 "attributes": {"threats": ["threat.scratch"], "status": "required"}})
    paths.model.write_text(engine.dump_yaml(model), encoding="utf-8")
    # a full merge can never delete the mitigation: it is carried over
    full = engine.load_model(paths.model)
    full["mitigations"] = [m for m in full["mitigations"] if m["id"] != "mitigation.scratch"]
    notes = []
    merged, _ = engine.merge_models(model, full, paths, engine.load_profiles(["stride"]), notes=notes)
    assert "mitigation.scratch" in {m["id"] for m in merged["mitigations"]}
    assert any("mitigation.scratch" in n for n in notes)
    # the patch can
    patch = {"remove": ["mitigation.scratch", "threat.scratch"]}
    assert _cli(engine, rag_repo, "merge", "--patch", "--incoming", _write_patch(rag_feature, patch)) == 0
    after = engine.load_model(paths.model)
    assert "mitigation.scratch" not in {m["id"] for m in after["mitigations"]}
    scratch = {t["id"]: t for t in after["threats"]}["threat.scratch"]
    assert scratch["attributes"]["status"] == "retired" and scratch["attributes"]["retired_reason"] == "Retired by patch"


def test_merge_patch_rejects_history_edits_dangling_removals_and_unknown_ids(engine, rag_repo, rag_feature, capsys):
    paths = engine.Paths(rag_repo, rag_feature)
    before = paths.model.read_text(encoding="utf-8")
    model = engine.load_model(paths.model)
    decision = model["decisions"][0]
    used_mitigation = model["requirements"][0]["mitigations"][0]
    for patch, needle in (
        ({"remove": [decision["id"]]}, "never deleted"),
        ({"decisions": [{"id": decision["id"], "rationale": "rewritten"}]}, "append-only"),
        ({"remove": ["component.does-not-exist"]}, "matches nothing"),
        ({"remove": [used_mitigation]}, "unknown mitigation"),
        ({"threatz": []}, "unknown top-level key"),
    ):
        assert _cli(engine, rag_repo, "merge", "--patch", "--incoming", _write_patch(rag_feature, patch)) == 1
        assert needle in capsys.readouterr().err
        assert paths.model.read_text(encoding="utf-8") == before, "a rejected patch writes nothing"


def test_remove_is_refused_outside_patch_mode(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    doc = engine.load_model(paths.model)
    doc["remove"] = ["threat.rag-poisoning"]
    with pytest.raises(SystemExit, match="only valid in a patch"):
        _cli(engine, rag_repo, "merge", "--incoming", _write_patch(rag_feature, doc))


def test_full_merge_reports_dropped_structure(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    existing = engine.load_model(paths.model)
    incoming = json.loads(json.dumps(existing))
    incoming["trustZones"].append({"id": "tz.extra", "name": "Extra", "risk": {"trustRating": 10}})
    existing["trustZones"].append({"id": "tz.forgotten", "name": "Forgotten", "risk": {"trustRating": 10}})
    notes = []
    _, stats = engine.merge_models(existing, incoming, paths, engine.load_profiles(["stride"]), notes=notes)
    assert stats["removed"] == 1 and any("tz.forgotten" in n and "dropped" in n for n in notes)


def test_rehash_clears_drift_without_touching_the_model(engine, rag_repo, rag_feature, capsys):
    paths = engine.Paths(rag_repo, rag_feature)
    assert _cli(engine, rag_repo, "rehash") == 0
    paths.spec.write_text(paths.spec.read_text(encoding="utf-8") + "\nA typo fix.\n", encoding="utf-8")
    cfg = engine.load_config(rag_repo)
    assert any(f.check == "C9" for f in engine.run_checks(paths, cfg)[0])
    before = engine.load_model(paths.model)
    assert _cli(engine, rag_repo, "rehash", "--dry-run") == 0
    assert engine.load_model(paths.model) == before
    capsys.readouterr()
    assert _cli(engine, rag_repo, "rehash") == 0
    assert "spec.md: changed" in capsys.readouterr().out
    after = engine.load_model(paths.model)
    assert not any(f.check == "C9" for f in engine.run_checks(paths, cfg)[0])
    before["threatspec"].pop("sources"); after["threatspec"].pop("sources")
    assert engine.dump_yaml(after) == engine.dump_yaml(before), "rehash changes the recorded hashes and nothing else"


def test_techniques_lists_profiles_without_a_feature(engine, tmp_path, capsys):
    assert engine.main(["--repo", str(tmp_path), "techniques", "--profiles", "stride,llm", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert [p["profile"] for p in data["profiles"]] == ["stride", "llm"]
    stride = {t["id"]: t for t in data["profiles"][0]["techniques"]}
    dep = stride["dependency-compromise"]
    assert dep["category"] == "Tampering" and dep["surfaces"] == ["third-party-code"] and "CWE-1357" in dep["cwes"]
    assert dep["mappings"] == {"owasp-top10-2025": ["A03"]} and "dependency-gate" in dep["mitigations"]
    assert engine.main(["--repo", str(tmp_path), "techniques"]) == 0
    md = capsys.readouterr().out
    assert "## Profile `stride`" in md and "| `dependency-compromise` |" in md and "`third-party-code`" in md
    with pytest.raises(SystemExit, match="unknown profile"):
        engine.main(["--repo", str(tmp_path), "techniques", "--profiles", "nope"])


# --------------------------------------------------------------------------- 0.3.1 field feedback

def _spec_hash(model):
    return {s["path"]: s["sha256"] for s in model["threatspec"]["sources"]}


def test_merge_patch_keeps_source_hashes_unless_asked(engine, rag_repo, rag_feature, capsys):
    paths = engine.Paths(rag_repo, rag_feature)
    assert _cli(engine, rag_repo, "rehash") == 0
    recorded = _spec_hash(engine.load_model(paths.model))
    paths.spec.write_text(paths.spec.read_text(encoding="utf-8") + "\nA new flow.\n", encoding="utf-8")
    cfg = engine.load_config(rag_repo)
    mit = engine.load_model(paths.model)["mitigations"][0]
    patch = {"mitigations": [{"id": mit["id"], "attributes": {"touchpoints": ["src/elsewhere.py"]}}]}
    capsys.readouterr()
    assert _cli(engine, rag_repo, "merge", "--patch", "--incoming", _write_patch(rag_feature, patch)) == 0
    assert "source hashes kept; spec.md changed" in capsys.readouterr().err
    assert _spec_hash(engine.load_model(paths.model)) == recorded, "a patch is not an implicit rehash"
    assert any(f.check == "C9" for f in engine.run_checks(paths, cfg)[0])
    assert _cli(engine, rag_repo, "merge", "--patch", "--record-sources", "--incoming",
                _write_patch(rag_feature, patch)) == 0
    assert _spec_hash(engine.load_model(paths.model)) != recorded
    assert not any(f.check == "C9" for f in engine.run_checks(paths, cfg)[0])


def test_full_merge_still_records_source_hashes(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    paths.spec.write_text(paths.spec.read_text(encoding="utf-8") + "\nEdited.\n", encoding="utf-8")
    model = engine.load_model(paths.model)
    merged, _ = engine.merge_models(model, model, paths, engine.load_profiles(["stride"]))
    assert _spec_hash(merged)["spec.md"] == engine.source_hash(paths.spec)


def _no_markers(engine, rag_repo):
    cfg_dir = rag_repo / ".specify" / "extensions" / "threatspec"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "threatspec-config.yml").write_text("verification:\n  evidence_markers: []\n", encoding="utf-8")
    return engine.load_config(rag_repo)


def test_empty_evidence_markers_turn_marker_evidence_off(engine, rag_repo, rag_feature):
    cfg = _no_markers(engine, rag_repo)
    assert cfg["verification"]["evidence_markers"] == []
    ev = engine.find_evidence(rag_repo, "SR-001", cfg, [], feature=rag_feature.name)
    assert ev["test_files"] == [] and ev["marker"] is None
    assert engine.evidence_markers({}) == ["SR-"], "an absent key keeps the default"


def test_remediation_tasks_omit_the_marker_clause_without_markers(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    cfg = _no_markers(engine, rag_repo)
    vf = rag_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(parents=True, exist_ok=True)
    vf.write_text(yaml.safe_dump({"verdicts": [
        {"requirement": "SR-002", "verdict": "missing", "method": "review", "evidence": "none", "result": "fail"},
    ]}), encoding="utf-8")
    engine.converge_apply(paths, cfg, vf, commit="c1", only=["SR-002"])
    appended = [l for l in paths.tasks.read_text(encoding="utf-8").splitlines() if "[SR-002] Implement" in l]
    assert appended and "mark its test" not in appended[0]


def test_evidence_scan_prunes_skipped_dirs_without_entering_them(engine, rag_repo, monkeypatch):
    nm = rag_repo / "tests" / "node_modules" / "pkg"
    nm.mkdir(parents=True)
    (nm / "x.test.js").write_text("SR-001", encoding="utf-8")
    seen = []
    real_walk = engine.os.walk

    def walk(top, *a, **k):
        for root, dirs, files in real_walk(top, *a, **k):
            seen.append(Path(root).name)
            yield root, dirs, files
    monkeypatch.setattr(engine.os, "walk", walk)
    ev = engine.find_evidence(rag_repo, "SR-001", engine.load_config(rag_repo), [])
    assert ev["test_files"] == ["tests/agent/test_prompt_injection.py"]
    assert "node_modules" not in seen and "pkg" not in seen


def test_evidence_scan_honours_gitignore(engine, rag_repo):
    import shutil
    import subprocess
    if not shutil.which("git"):
        pytest.skip("git not installed")
    subprocess.run(["git", "init", "-q", str(rag_repo)], check=True)
    (rag_repo / ".gitignore").write_text("tests/generated/\n", encoding="utf-8")
    gen = rag_repo / "tests" / "generated"
    gen.mkdir()
    (gen / "snapshot.py").write_text("SR-001", encoding="utf-8")
    (rag_repo / "tests" / "agent" / "test_untracked.py").write_text("# SR-001\n", encoding="utf-8")
    ev = engine.find_evidence(rag_repo, "SR-001", engine.load_config(rag_repo), [])
    assert ev["test_files"] == ["tests/agent/test_prompt_injection.py", "tests/agent/test_untracked.py"]


# --------------------------------------------------------------------------- marker qualifiers

@pytest.mark.parametrize("line", [
    "# 007-rag-assistant/SR-001 and SR-002",
    "# 007-rag-assistant/SR-001, SR-002",
    "def test_rag_assistant_sr_001_and_sr_002(): pass",
])
def test_a_qualifier_covers_every_id_joined_to_it(engine, rag_repo, rag_feature, line):
    _sibling_feature_with(rag_repo, "SR-002")
    (rag_repo / "tests" / "agent" / "test_joined.py").write_text(line + "\n", encoding="utf-8")
    ev = engine.find_evidence(rag_repo, "SR-002", engine.load_config(rag_repo), [], feature=rag_feature.name,
                              other_features=["008-billing"])
    assert "tests/agent/test_joined.py" in ev["test_files"]
    assert ev["ambiguous_test_files"] == []


def test_bare_id_in_a_file_qualified_for_one_feature_is_inferred_not_ambiguous(engine, rag_repo, rag_feature):
    _sibling_feature_with(rag_repo, "SR-002")
    (rag_repo / "tests" / "agent" / "test_ctx.py").write_text(
        "# 007-rag-assistant/SR-001\n\ndef test_limit():\n    # SR-002: per-user limit\n    pass\n", encoding="utf-8")
    ev = engine.find_evidence(rag_repo, "SR-002", engine.load_config(rag_repo), [], feature=rag_feature.name,
                              other_features=["008-billing"])
    # a hint for the judge, never evidence by itself, and no ambiguity noise
    assert "tests/agent/test_ctx.py" not in ev["test_files"]
    assert ev["inferred_test_files"] == [{"path": "tests/agent/test_ctx.py", "inferred_from": "file context"}]
    assert ev["ambiguous_test_files"] == []
    billing = engine.find_evidence(rag_repo, "SR-002", engine.load_config(rag_repo), [], feature="008-billing",
                                   other_features=[rag_feature.name])
    assert billing["other_feature_test_files"] == [{"path": "tests/agent/test_ctx.py", "features": [rag_feature.name]}]


@pytest.mark.parametrize("text", ["# SR-001/SR-002\n", "x = 'SR-001_and_SR-002'\n", "@pytest.mark.sr_001_sr_002\n"])
def test_an_id_is_never_swallowed_into_the_qualifier_of_the_next(engine, rag_repo, text):
    (rag_repo / "tests" / "agent" / "test_pair.py").write_text(text, encoding="utf-8")
    for rid in ("SR-001", "SR-002"):
        ev = engine.find_evidence(rag_repo, rid, engine.load_config(rag_repo), [])
        assert "tests/agent/test_pair.py" in ev["test_files"], rid


def test_a_distant_bare_id_is_not_joined_and_ids_never_match_mid_word(engine, rag_repo, rag_feature):
    _sibling_feature_with(rag_repo, "SR-002")
    _sibling_feature_with(rag_repo, "SR-005", name="009-other")
    (rag_repo / "tests" / "agent" / "test_far.py").write_text(
        "# 007-rag-assistant/SR-001 and 009-other/SR-005\n# unrelated: SR-002\n# USR-002 is a user id\n",
        encoding="utf-8")
    ev = engine.find_evidence(rag_repo, "SR-002", engine.load_config(rag_repo), [], feature=rag_feature.name,
                              other_features=["008-billing"])
    assert [a["path"] for a in ev["ambiguous_test_files"]] == ["tests/agent/test_far.py"]
    (rag_repo / "tests" / "agent" / "test_far.py").write_text("# USR-002 is a user id\n", encoding="utf-8")
    ev = engine.find_evidence(rag_repo, "SR-002", engine.load_config(rag_repo), [], feature=rag_feature.name)
    assert "tests/agent/test_far.py" not in ev["test_files"]


def test_printed_marker_is_the_full_directory_and_the_slug_form_still_reads(engine, rag_repo, rag_feature):
    (rag_repo / "tests" / "agent" / "test_slug.py").write_text("# rag-assistant/SR-002\n", encoding="utf-8")
    ev = engine.find_evidence(rag_repo, "SR-002", engine.load_config(rag_repo), [], feature=rag_feature.name,
                              other_features=["008-billing"])
    assert ev["marker"] == "007-rag-assistant/SR-002"
    assert "tests/agent/test_slug.py" in ev["test_files"]
