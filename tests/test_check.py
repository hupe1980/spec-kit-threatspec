import json
from pathlib import Path

import yaml


def run_check(engine, repo: Path, feature: Path):
    paths = engine.Paths(repo, feature)
    cfg = engine.load_config(repo)
    findings, metrics = engine.run_checks(paths, cfg)
    return findings, metrics, paths


def checks(findings):
    return {f.check for f in findings}


def linked(findings):
    """Checks other than the LOW C5 hint that a test requirement's tasks contain no test task."""
    return {f.check for f in findings if not (f.check == "C5" and f.severity == "low")}


def test_good_fixture_only_reports_expected_gaps(engine, rag_repo, rag_feature):
    findings, metrics, _ = run_check(engine, rag_repo, rag_feature)
    ids = checks(findings)
    # No structural problems
    assert "C1" not in ids and "C2" not in ids and "C3" not in ids and "C4" not in ids
    # Every SR has a task in the fixture tasks.md; SR-002 and SR-003 have no test task (LOW hint)
    assert "C5" not in linked(findings)
    assert sorted(f.location.split("#")[1] for f in findings if f.check == "C5") == ["SR-002", "SR-003"]
    # No verification yet → C6 for each requirement
    assert sum(1 for f in findings if f.check == "C6") == 3
    # The golden fixture records real source hashes → no drift
    assert "C9" not in ids
    assert metrics["requirements"] == 3 and metrics["requirements_with_tasks"] == 3
    assert engine.worst_severity(findings) == "medium"  # C6 stays MEDIUM until converge has run once


def test_broken_fixture_reports_c2_c3_c4_c7_c10_c11(engine, tmp_path):
    repo = tmp_path / "repo"
    feature = repo / "specs" / "001-broken"
    feature.mkdir(parents=True)
    (repo / ".specify").mkdir()
    src = Path(__file__).parent / "fixtures" / "broken" / "threat-model.yaml"
    (feature / "threat-model.yaml").write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    findings, _, paths = run_check(engine, repo, feature)
    ids = checks(findings)
    assert {"C2", "C3", "C4", "C7", "C10", "C11"} <= ids
    assert engine.worst_severity(findings) == "critical"
    assert engine.exit_code_for(findings, strict=False) == 2
    sarif = json.loads(engine.report_sarif(findings, paths))
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]


def test_drift_detected_after_spec_change(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    model = engine.load_model(paths.model)
    model["threatspec"]["sources"] = engine.sources_for(paths)
    paths.model.write_text(engine.dump_yaml(model), encoding="utf-8")
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    assert "C9" not in checks(findings)
    paths.spec.write_text(paths.spec.read_text(encoding="utf-8") + "\n- **FR-009**: New requirement.\n", encoding="utf-8")
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    assert any(f.check == "C9" and f.severity == "medium" for f in findings)


def test_c6_severity_follows_implementation_state(engine, rag_repo, rag_feature):
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    c6 = {f.location.split("#")[1]: f for f in findings if f.check == "C6"}
    assert c6["SR-001"].severity == "medium"    # tasks done, critical threat, but converge never ran
    assert "HIGH once converge has run" in c6["SR-001"].summary
    (rag_feature / "security").mkdir()
    (rag_feature / "security" / "convergence-report.json").write_text("{}", encoding="utf-8")
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    c6 = {f.location.split("#")[1]: f for f in findings if f.check == "C6"}
    assert c6["SR-001"].severity == "high"      # tasks done, mitigates a critical threat
    assert c6["SR-003"].severity == "high"      # tasks done, mitigates a high threat
    assert c6["SR-002"].severity == "low"       # T013 still open → implementation not started
    assert "not started" in c6["SR-002"].summary


def test_missing_task_is_c5(engine, rag_repo, rag_feature):
    tasks = rag_feature / "tasks.md"
    tasks.write_text(tasks.read_text(encoding="utf-8").replace("[SR-002]", ""), encoding="utf-8")
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    assert any(f.check == "C5" and "SR-002" in f.summary for f in findings)


def test_report_md_has_table_and_next_actions(engine, rag_repo, rag_feature):
    findings, metrics, paths = run_check(engine, rag_repo, rag_feature)
    md = engine.report_md(findings, metrics, paths, "warn")
    assert "| ID | Check | Severity |" in md and "**Next actions**" in md


def test_dump_is_deterministic(engine, rag_feature):
    model = engine.load_yaml(rag_feature / "threat-model.yaml")
    a = engine.dump_yaml(model)
    shuffled = dict(reversed(list(model.items())))
    shuffled["threats"] = list(reversed(shuffled["threats"]))
    assert engine.dump_yaml(shuffled) == a


def test_needs_clarification_threats_are_c12_not_c3(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    model = engine.load_model(paths.model)
    model["threats"].append({"id": "threat.nc-auth", "name": "[NEEDS CLARIFICATION: auth method for ticket API]",
                             "categories": ["Spoofing"], "risk": {"likelihood": 0, "impact": 0},
                             "attributes": {"disposition": "needs-clarification", "status": "open", "source": "spec.md#FR-004"}})
    profiles = engine.load_profiles(["stride"])
    merged, _ = engine.merge_models(model, model, paths, profiles)
    nc = next(t for t in merged["threats"] if t["id"] == "threat.nc-auth")
    assert nc["attributes"]["severity"] == "unrated"
    assert engine.schema_validate(merged) == []
    paths.model.write_text(engine.dump_yaml(merged), encoding="utf-8")
    findings, metrics, _ = run_check(engine, rag_repo, rag_feature)
    assert any(f.check == "C12" and "threat.nc-auth" in f.location for f in findings)
    assert not any(f.check in ("C3", "C10") and "threat.nc-auth" in f.location for f in findings)
    assert metrics["needs_clarification"] == 1 and metrics["threats"] == 4
    md = engine.render_markdown(merged, merged, paths, engine.load_config(rag_repo))
    assert "| Needs clarification |" in md and "### Needs clarification" in md


def test_yaml_parse_error_is_reported_cleanly(engine, tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("threats:\n  - name: [NEEDS CLARIFICATION: unquoted marker\n", encoding="utf-8")
    import pytest
    with pytest.raises(SystemExit) as exc:
        engine.load_yaml(bad)
    assert "YAML parse error" in str(exc.value) and "quote" in str(exc.value)


def test_rendering_sr_block_is_not_drift(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    model = engine.load_model(paths.model)
    model["threatspec"]["sources"] = engine.sources_for(paths)
    paths.model.write_text(engine.dump_yaml(model), encoding="utf-8")
    engine.upsert_sr_block(paths.spec, engine.sr_block(model))
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    assert "C9" not in checks(findings)
    # a human edit outside the block is still drift
    paths.spec.write_text(paths.spec.read_text(encoding="utf-8").replace("FR-005", "FR-005 (changed)"), encoding="utf-8")
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    assert any(f.check == "C9" and f.location == "spec.md" for f in findings)


def test_coverage_tables(engine, rag_repo, rag_feature):
    cov = engine.coverage(engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo))
    by_tech = {t["technique"]: t for t in cov["techniques"]}
    assert by_tech["prompt-injection-indirect"]["state"] == "threat" and by_tech["prompt-injection-indirect"]["threats"] == ["threat.rag-poisoning"]
    assert by_tech["model-supply-chain"]["state"] == "not-applicable"
    assert by_tech["unbounded-consumption"]["state"] == "no-threat-detected"
    assert by_tech["injection"]["state"] == "uncovered"          # external-input present, nothing recorded
    assert by_tech["cross-tenant-leak"]["state"] == "surface-absent"
    reqs = {r["id"]: r for r in cov["requirements"]}
    assert reqs["SR-001"]["tasks"] == ["T011*", "T012*"] and reqs["SR-002"]["tasks"] == ["T013"]
    md = engine.coverage_md(cov)
    assert "### Techniques" in md and "### Requirements" in md and "Uncovered techniques" in md


def test_c6_low_findings_are_aggregated(engine, tmp_path, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    paths.tasks.unlink()  # no tasks → every SR "not started"
    model = engine.load_model(paths.model)
    for i in range(4, 9):
        model["requirements"].append({"id": f"SR-00{i}", "statement": "x MUST y", "mitigations": ["mitigation.rate-limit-ask"]})
    paths.model.write_text(engine.dump_yaml(model), encoding="utf-8")
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    c6 = [f for f in findings if f.check == "C6"]
    assert len(c6) == 1 and "8 requirements" in c6[0].summary


def test_coverage_footer_omits_retired_clarifications(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    model = engine.load_model(paths.model)
    for slug, status in (("open-q", "open"), ("answered-q", "retired")):
        model["threats"].append({"id": f"threat.{slug}", "name": f"[NEEDS CLARIFICATION: {slug}]", "categories": ["Spoofing"],
                                 "risk": {"likelihood": 0, "impact": 0},
                                 "attributes": {"disposition": "needs-clarification", "status": status, "severity": "unrated"}})
    paths.model.write_text(engine.dump_yaml(model), encoding="utf-8")
    cov = engine.coverage(paths, engine.load_config(rag_repo))
    assert cov["needs_clarification"] == ["threat.open-q"]
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    assert [f for f in findings if f.check == "C12" and "answered-q" in f.location] == []


def test_c8_respects_recorded_exclusions(engine, rag_repo, rag_feature):
    paths = engine.Paths(rag_repo, rag_feature)
    spec = paths.spec
    spec.write_text(spec.read_text(encoding="utf-8").replace("- **Conversation**:", "- **Open Event**: A counter of opens.\n- **Conversation**:"), encoding="utf-8")
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    c8 = [f for f in findings if f.check == "C8" and "Open Event" in f.summary]
    assert c8 and "threatspec.exclusions" in c8[0].recommendation
    model = engine.load_model(paths.model)
    model["threatspec"]["exclusions"] = [{"entity": "Open Event", "reason": "Folded into a counter column; no separate asset"}]
    model["threatspec"]["sources"] = engine.sources_for(paths)
    paths.model.write_text(engine.dump_yaml(model), encoding="utf-8")
    assert engine.schema_validate(model) == []
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    assert not any(f.check == "C8" for f in findings)


def test_strict_flag_is_reflected_in_report_and_exit_code(engine, rag_repo, rag_feature, capsys):
    # fixture state: worst finding is HIGH (C6 on done-but-unverified SRs) → exit 1 either way; header must match the gate
    rc = engine.main(["--repo", str(rag_repo), "--feature-dir", str(rag_feature), "check", "--format", "json", "--strict"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and out["enforcement"] == "strict"
    rc = engine.main(["--repo", str(rag_repo), "--feature-dir", str(rag_feature), "check", "--format", "md", "--strict", "--persist"])
    md = capsys.readouterr().out
    assert "Enforcement: `strict`" in md
    assert "Enforcement: `strict`" in (rag_feature / "security" / "check-report.md").read_text(encoding="utf-8")
    rc = engine.main(["--repo", str(rag_repo), "--feature-dir", str(rag_feature), "check", "--format", "json"])
    assert json.loads(capsys.readouterr().out)["enforcement"] == "warn"


def test_source_hash_is_line_ending_independent(engine, rag_repo, rag_feature):
    """A CRLF checkout (git autocrlf on Windows) must hash identically to an LF one."""
    paths = engine.Paths(rag_repo, rag_feature)
    lf = {n: engine.source_hash(rag_feature / n) for n in ("spec.md", "plan.md")}
    for n in ("spec.md", "plan.md"):
        raw = (rag_feature / n).read_bytes()
        (rag_feature / n).write_bytes(raw.replace(b"\n", b"\r\n"))
        assert b"\r\n" in (rag_feature / n).read_bytes()
    crlf = {n: engine.source_hash(rag_feature / n) for n in ("spec.md", "plan.md")}
    assert crlf == lf, "hashes must not depend on line endings"
    model = engine.load_model(paths.model)
    model["threatspec"]["sources"] = engine.sources_for(paths)
    paths.model.write_text(engine.dump_yaml(model), encoding="utf-8")
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    assert "C9" not in checks(findings), "CRLF checkout must not register as drift"


def test_reported_paths_use_forward_slashes(engine, rag_repo, rag_feature):
    """Evidence and SARIF paths must be POSIX-style on every platform."""
    ev = engine.find_evidence(rag_repo, "SR-001", engine.load_config(rag_repo), [])
    assert all("\\" not in p for p in ev["test_files"]) and ev["test_files"]
    paths = engine.Paths(rag_repo, rag_feature)
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    sarif = json.loads(engine.report_sarif(findings, paths))
    uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in sarif["runs"][0]["results"]]
    assert uris and all("\\" not in u for u in uris)


def test_task_lines_accept_bold_waiting_and_suffixed_ids(engine, tmp_path):
    tasks = tmp_path / "tasks.md"
    tasks.write_text("\n".join([
        "- [ ] T001 [SR-001] plain",
        "- [x] **T002** [SR-002] bold, done",
        "- [~] T003 [SR-003] in progress",
        "- [ ] **T006a** [SR-004] inserted, bold",
        "- [ ] T007ab not a task id",
        "- [ ] T0 too short",
    ]) + "\n", encoding="utf-8")
    parsed = {t["id"]: t for t in engine.parse_tasks(tasks)}
    assert list(parsed) == ["T001", "T002", "T003", "T006a"]
    assert parsed["T002"]["done"] is True and parsed["T002"]["srs"] == ["SR-002"]
    assert parsed["T002"]["text"] == "[SR-002] bold, done"  # closing ** is not part of the text
    assert parsed["T003"]["done"] is False                  # [~] is still open
    assert parsed["T006a"]["srs"] == ["SR-004"]


def test_bold_task_ids_link_requirements(engine, rag_repo, rag_feature):
    tasks = rag_feature / "tasks.md"
    text = tasks.read_text(encoding="utf-8")
    for n in ("T011", "T012", "T013", "T021"):
        text = text.replace(f"] {n} ", f"] **{n}** ")
    tasks.write_text(text, encoding="utf-8")
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    assert "C5" not in linked(findings)


def _with_baseline(rag_repo, rag_feature, baseline_reqs):
    baseline = rag_repo / ".specify" / "memory" / "threat-model.yaml"
    baseline.parent.mkdir(parents=True, exist_ok=True)
    baseline.write_text(yaml.safe_dump({"otmVersion": "0.2.0", "project": {"id": "base", "name": "Base"},
                                        "requirements": baseline_reqs}), encoding="utf-8")
    model = rag_feature / "threat-model.yaml"
    model.write_text(model.read_text(encoding="utf-8").replace("extends: null", "extends: ../../.specify/memory/threat-model.yaml"),
                     encoding="utf-8")
    return model


def test_feature_sr_reusing_baseline_id_is_c2(engine, rag_repo, rag_feature, capsys):
    model = _with_baseline(rag_repo, rag_feature, [
        {"id": "SR-001", "statement": "Baseline obligation", "mitigations": []},
        {"id": "SR-009", "statement": "Another baseline obligation", "mitigations": []},
    ])
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    c2 = [f for f in findings if f.check == "C2"]
    assert len(c2) == 1 and c2[0].severity == "critical"
    assert "SR-001" in c2[0].summary and "SR-009" in c2[0].summary  # names the clash and the highest baseline id
    assert engine.main(["validate", str(model)]) == 1
    assert "redefines baseline requirement SR-001" in capsys.readouterr().out


def test_feature_sr_after_baseline_numbering_is_clean(engine, rag_repo, rag_feature):
    model = _with_baseline(rag_repo, rag_feature, [{"id": "SR-900", "statement": "Baseline", "mitigations": []}])
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    assert "C2" not in checks(findings)
    assert engine.main(["validate", str(model)]) == 0


def test_malformed_sources_are_a_c1_finding_not_a_crash(engine, rag_repo, rag_feature):
    # `sources` holds `{path, sha256}` records; a model that lists plain document names there
    # (an easy mistake when writing a project baseline by hand) used to crash `check` at the
    # drift step after C1 had already been recorded.
    model_path = rag_feature / "threat-model.yaml"
    model = yaml.safe_load(model_path.read_text(encoding="utf-8"))
    model["threatspec"]["sources"] = ["spec.md", "concepts/OVERVIEW.md"]
    model_path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    assert "C1" in checks(findings)


def test_untagged_mention_is_a_medium_c5_with_the_line(engine, rag_repo, rag_feature):
    tasks = rag_feature / "tasks.md"
    tasks.write_text(tasks.read_text(encoding="utf-8").replace("[SR-002]", "(SR-002)"), encoding="utf-8")
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    c5 = [f for f in findings if f.check == "C5" and f.severity != "low"]
    assert len(c5) == 1 and c5[0].severity == "medium"
    assert "tasks.md:13 (T013)" in c5[0].summary and "[SR-002]" in c5[0].recommendation


def test_deterrent_only_mitigation_is_a_medium_c3(engine, rag_repo, rag_feature):
    model_path = rag_feature / "threat-model.yaml"
    model = yaml.safe_load(model_path.read_text(encoding="utf-8"))
    for m in model["mitigations"]:
        if m["id"] == "mitigation.rate-limit-ask":
            m["attributes"]["kind"] = "deterrent"
    model_path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    c3 = [f for f in findings if f.check == "C3"]
    assert [f.location.split("#")[1] for f in c3] == ["threat.inference-exhaustion"]
    assert c3[0].severity == "medium" and "deterrents" in c3[0].summary


def _feature_defining(repo, rid, name="008-billing"):
    d = repo / "specs" / name
    d.mkdir(parents=True)
    (d / "threat-model.yaml").write_text(yaml.safe_dump({"requirements": [{"id": rid, "statement": "x"}]}), encoding="utf-8")


def test_c14_bare_shared_id_in_source(engine, rag_repo, rag_feature):
    src = rag_repo / "src" / "agent" / "limits.py"
    src.write_text("# enforces SR-002 per user\nLIMIT = 5\n", encoding="utf-8")
    (rag_repo / "docs").mkdir()
    (rag_repo / "docs" / "notes.md").write_text("SR-002 is documented here\n", encoding="utf-8")
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    assert "C14" not in checks(findings)  # no other feature defines SR-002 yet
    _feature_defining(rag_repo, "SR-002")
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    c14 = [f for f in findings if f.check == "C14"]
    assert [f.location for f in c14] == ["src/agent/limits.py#L1"]  # docs and tests are not source
    assert c14[0].severity == "low" and "008-billing" in c14[0].summary
    assert "`007-rag-assistant/SR-002`" in c14[0].recommendation
    sarif = json.loads(engine.report_sarif(findings, engine.Paths(rag_repo, rag_feature)))
    (c14_result,) = [r for r in sarif["runs"][0]["results"] if r["ruleId"] == "C14"]
    assert c14_result["locations"][0]["physicalLocation"] == {"artifactLocation": {"uri": "src/agent/limits.py"},
                                                              "region": {"startLine": 1}}
    src.write_text("# enforces 007-rag-assistant/SR-002 per user\n", encoding="utf-8")
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    assert "C14" not in checks(findings)


def test_c14_skips_tests_in_a_nested_test_dir(engine, rag_repo, rag_feature):
    cfg_dir = rag_repo / ".specify" / "extensions" / "threatspec"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "threatspec-config.yml").write_text("verification:\n  test_dirs: [backend/tests]\n", encoding="utf-8")
    test = rag_repo / "backend" / "tests" / "test_limits.py"
    test.parent.mkdir(parents=True)
    test.write_text("# SR-002\n", encoding="utf-8")
    src = rag_repo / "backend" / "src" / "limits.py"
    src.parent.mkdir(parents=True)
    src.write_text("# SR-002\n", encoding="utf-8")
    _feature_defining(rag_repo, "SR-002")
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    assert [f.location for f in findings if f.check == "C14"] == ["backend/src/limits.py#L1"]


def test_c14_line_for_identifier_spelling_and_c5_cross_reference(engine, rag_repo, rag_feature):
    _feature_defining(rag_repo, "SR-002")
    (rag_repo / "src" / "agent" / "ids.py").write_text("x = 1\n\ndef check_sr_002():\n    pass\n", encoding="utf-8")
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    assert [f.location for f in findings if f.check == "C14"] == ["src/agent/ids.py#L3"]
    tasks = rag_feature / "tasks.md"
    tasks.write_text(tasks.read_text(encoding="utf-8").replace("[SR-002]", "").replace(
        "[SR-003] Require", "[SR-003] Require (reuses the SR-002 limiter)"), encoding="utf-8")
    findings, _, _ = run_check(engine, rag_repo, rag_feature)
    (c5,) = [f for f in findings if f.check == "C5" and f.severity != "low"]
    assert c5.severity == "high" and "has no task" in c5.summary
