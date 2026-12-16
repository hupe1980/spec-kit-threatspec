"""Where evidence lives: colocated test files, Rust #[cfg(test)] modules, feature-gated tests, and the marker
default when specs/ is git-ignored. Plus the checks that read the same facts (C5 test task, C14, C15, C7)."""
import shutil
import subprocess

import pytest
import yaml


def _cfg(engine, repo):
    return engine.load_config(repo)


def test_rust_unit_tests_in_src_are_evidence_but_production_code_is_not(engine, rag_repo):
    src = rag_repo / "src" / "verify.rs"
    src.write_text("// SR-002 is implemented here\npub fn verify() {}\n\n#[cfg(test)]\nmod tests {\n"
                   "    // SR-001: forged signatures are rejected\n    #[test]\n    fn rejects_forged() {}\n}\n",
                   encoding="utf-8")
    cfg = _cfg(engine, rag_repo)
    assert "src/verify.rs" in engine.find_evidence(rag_repo, "SR-001", cfg, [])["test_files"]
    # the id above #[cfg(test)] is production code: never evidence
    assert "src/verify.rs" not in engine.find_evidence(rag_repo, "SR-002", cfg, [])["test_files"]
    (text,) = [t for p, t in engine.test_sources(rag_repo, cfg) if p == "src/verify.rs"]
    assert text.count("\n") == src.read_text(encoding="utf-8").count("\n")  # line numbers stay true


@pytest.mark.parametrize("name", ["src/components/ExtensionViews.test.ts", "pkg/auth/auth_test.go",
                                  "lib/limits.spec.js", "app/test_limits.py"])
def test_colocated_test_files_are_evidence(engine, rag_repo, name):
    f = rag_repo / name
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("// SR-002 per-user limit\n", encoding="utf-8")
    assert name in engine.find_evidence(rag_repo, "SR-002", _cfg(engine, rag_repo), [])["test_files"]


def test_test_patterns_can_be_overridden(engine, rag_repo):
    f = rag_repo / "src" / "limits.check.ts"
    f.write_text("// SR-002\n", encoding="utf-8")
    cfg = _cfg(engine, rag_repo)
    assert "src/limits.check.ts" not in engine.find_evidence(rag_repo, "SR-002", cfg, [])["test_files"]
    cfg["verification"]["test_patterns"] = ["*.check.*"]
    assert "src/limits.check.ts" in engine.find_evidence(rag_repo, "SR-002", cfg, [])["test_files"]


def test_feature_gated_evidence_is_flagged(engine, rag_repo, rag_feature):
    (rag_repo / "tests" / "limits.rs").write_text('#![cfg(feature = "rate-limit")]\n// SR-002\n#[test]\nfn t() {}\n',
                                                  encoding="utf-8")
    (rag_repo / "tests" / "quota.rs").write_text("// SR-002\n#[test]\nfn q() {}\n", encoding="utf-8")
    (rag_repo / "Cargo.toml").write_text('[package]\nname = "x"\n\n[[test]]\nname = "quota"\n'
                                         'required-features = ["quota", "std"]\n', encoding="utf-8")
    ev = engine.find_evidence(rag_repo, "SR-002", _cfg(engine, rag_repo), [])
    assert {"path": "tests/limits.rs", "features": ["rate-limit"]} in ev["feature_gated"]
    assert {"path": "tests/quota.rs", "features": ["quota", "std"]} in ev["feature_gated"]
    scan = engine.converge_scan(engine.Paths(rag_repo, rag_feature), _cfg(engine, rag_repo))
    assert any("--all-features" in n and "rate-limit" in n for n in scan["notes"])
    cfg = _cfg(engine, rag_repo)
    cfg["verification"]["test_command"] = "cargo test --locked --all-features"
    assert engine.converge_scan(engine.Paths(rag_repo, rag_feature), cfg)["notes"] == []


@pytest.mark.skipif(not shutil.which("git"), reason="git not installed")
def test_markers_default_to_none_when_specs_is_ignored(engine, rag_repo, rag_feature):
    cfg = _cfg(engine, rag_repo)
    assert engine.evidence_markers(cfg, rag_repo) == ["SR-"]
    subprocess.run(["git", "init", "-q", str(rag_repo)], check=True)
    (rag_repo / ".gitignore").write_text("specs/\n", encoding="utf-8")
    assert engine.evidence_markers(cfg, rag_repo) == []
    scan = engine.converge_scan(engine.Paths(rag_repo, rag_feature), cfg)
    assert scan["evidence_markers"] == []
    # an explicit list still wins, and C16 says it contradicts the ignored specs/
    cfg["verification"]["evidence_markers"] = ["SR-"]
    assert engine.evidence_markers(cfg, rag_repo) == ["SR-"]
    assert any("evidence_markers" in summary for _, _, summary, _ in engine.config_problems(rag_repo, cfg))


def test_c14_skips_colocated_tests_rust_test_modules_and_ignored_lines(engine, rag_repo, rag_feature):
    sibling = rag_repo / "specs" / "008-billing"
    sibling.mkdir()
    (sibling / "threat-model.yaml").write_text(yaml.safe_dump({"requirements": [{"id": "SR-001", "statement": "x"}]}),
                                               encoding="utf-8")
    comp = rag_repo / "src" / "components"
    comp.mkdir(parents=True)
    (comp / "ExtensionViews.test.ts").write_text("const fixture = 'SR-001';\n", encoding="utf-8")
    (rag_repo / "src" / "lib.rs").write_text("pub fn f() {}\n#[cfg(test)]\nmod tests { // SR-001\n}\n", encoding="utf-8")
    (rag_repo / "scripts").mkdir()
    (rag_repo / "scripts" / "lint.sh").write_text("# Nor a planning id (SR-001, FR-015) threatspec: ignore\n",
                                                  encoding="utf-8")
    findings, _ = engine.run_checks(engine.Paths(rag_repo, rag_feature), _cfg(engine, rag_repo))
    assert not [f for f in findings if f.check == "C14"]
    # production logic still reports
    (rag_repo / "src" / "gate.py").write_text("REQUIRED = 'SR-001'\n", encoding="utf-8")
    findings, _ = engine.run_checks(engine.Paths(rag_repo, rag_feature), _cfg(engine, rag_repo))
    (c14,) = [f for f in findings if f.check == "C14"]
    assert c14.location == "src/gate.py#L1" and "threatspec: ignore" in c14.recommendation


def test_c5_hint_when_no_tagged_task_writes_the_test(engine, rag_repo, rag_feature):
    findings, _ = engine.run_checks(engine.Paths(rag_repo, rag_feature), _cfg(engine, rag_repo))
    hints = {f.location.split("#")[1]: f for f in findings if f.check == "C5"}
    assert set(hints) == {"SR-002", "SR-003"} and all(f.severity == "low" for f in hints.values())
    assert "T013" in hints["SR-002"].summary
    # SR-001's T012 writes tests/agent/test_prompt_injection.py; a scan or ci requirement needs no test task
    model_path = rag_feature / "threat-model.yaml"
    model = yaml.safe_load(model_path.read_text(encoding="utf-8"))
    for r in model["requirements"]:
        if r["id"] == "SR-002":
            r["method"] = "scan"
    model_path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")
    findings, _ = engine.run_checks(engine.Paths(rag_repo, rag_feature), _cfg(engine, rag_repo))
    assert {f.location.split("#")[1] for f in findings if f.check == "C5"} == {"SR-003"}


def test_is_test_task(engine):
    cfg = {"verification": {}}
    assert engine.is_test_task("Add prompt-injection regression test", cfg)
    assert engine.is_test_task("Cover the limit in src/components/Limit.test.ts", cfg)
    assert engine.is_test_task("Property-based check of the parser", cfg)
    assert not engine.is_test_task("Add per-user rate limiting on POST /ask in src/api/routes.py", cfg)
    assert not engine.is_test_task("Implement the latest contest results view", cfg)


def test_c15_reports_techniques_no_model_evaluates(engine, rag_repo, rag_feature):
    model_path = rag_feature / "threat-model.yaml"
    model = yaml.safe_load(model_path.read_text(encoding="utf-8"))
    model["threatspec"]["surfaces"] = sorted(set(model["threatspec"].get("surfaces") or []) | {"derived-state"})
    model_path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")
    findings, _ = engine.run_checks(engine.Paths(rag_repo, rag_feature), _cfg(engine, rag_repo))
    c15 = {f.location.rsplit("/", 1)[1]: f for f in findings if f.check == "C15"}
    assert c15["stale-derived-state"].severity == "medium" and "added in ThreatSpec 0.5.0" in c15["stale-derived-state"].summary
    # a disposition, also an inherited one, or a threat settles it
    model["threatspec"].setdefault("dispositions", []).append(
        {"technique": "stale-derived-state", "disposition": "no-threat-detected", "reason": "the cache is rebuilt per request"})
    model_path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")
    findings, _ = engine.run_checks(engine.Paths(rag_repo, rag_feature), _cfg(engine, rag_repo))
    assert "stale-derived-state" not in {f.location.rsplit("/", 1)[1] for f in findings if f.check == "C15"}


def test_c7_names_the_limit_and_the_latest_date(engine, rag_repo, rag_feature):
    import datetime as dt
    model_path = rag_feature / "threat-model.yaml"
    model = yaml.safe_load(model_path.read_text(encoding="utf-8"))
    threat = model["threats"][0]["id"]
    far = (engine.today() + dt.timedelta(days=400)).isoformat()
    model["decisions"] = [{"id": "decision.long", "threat": threat, "status": "accepted", "owner": "sec",
                           "rationale": "x", "expires": far}]
    model_path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")
    findings, _ = engine.run_checks(engine.Paths(rag_repo, rag_feature), _cfg(engine, rag_repo))
    (c7,) = [f for f in findings if f.check == "C7"]
    latest = (engine.today() + dt.timedelta(days=180)).isoformat()
    assert "180 days" in c7.summary and latest in c7.summary and latest in c7.recommendation


def test_merge_notes_a_kept_decision_that_differs(engine, rag_repo, rag_feature):
    existing = yaml.safe_load((rag_feature / "threat-model.yaml").read_text(encoding="utf-8"))
    threat = existing["threats"][0]["id"]
    existing["decisions"] = [{"id": "decision.x", "threat": threat, "status": "accepted", "owner": "sec",
                              "rationale": "r", "expires": "2027-01-01"}]
    incoming = yaml.safe_load(yaml.safe_dump(existing))
    incoming["decisions"][0]["expires"] = "2027-03-01"
    notes = []
    merged, _ = engine.merge_models(existing, incoming, engine.Paths(rag_repo, rag_feature),
                                    engine.load_profiles(["stride"]), notes=notes)
    assert merged["decisions"][0]["expires"] == "2027-01-01"
    assert any("decision.x differs" in n and "expires" in n and "2027-03-01" in n for n in notes)


def test_threats_with_only_risk_get_a_severity_and_baseline_threats_are_counted(engine, rag_repo, rag_feature):
    base = rag_repo / ".specify" / "memory" / "threat-model.yaml"
    base.parent.mkdir(parents=True)
    feature_model = yaml.safe_load((rag_feature / "threat-model.yaml").read_text(encoding="utf-8"))
    baseline = {"otmVersion": "0.2.0", "project": {"id": "p", "name": "p"}, "threatspec": {"version": "0.1"},
                "threats": [{"id": "threat.base-leak", "name": "Leak", "categories": ["Information Disclosure"],
                             "risk": {"likelihood": 80, "impact": 80}, "attributes": {"status": "open"}}]}
    base.write_text(yaml.safe_dump(baseline), encoding="utf-8")
    feature_model["threatspec"]["extends"] = "../../.specify/memory/threat-model.yaml"
    for t in feature_model["threats"]:
        (t.get("attributes") or {}).pop("severity", None)
    (rag_feature / "threat-model.yaml").write_text(yaml.safe_dump(feature_model, sort_keys=False), encoding="utf-8")
    _, metrics = engine.run_checks(engine.Paths(rag_repo, rag_feature), _cfg(engine, rag_repo))
    assert "unknown" not in metrics["threats_by_severity"]
    assert metrics["baseline_threats"] == 1 and metrics["baseline_threats_by_severity"] == {"critical": 1}
    model = engine.load_model(rag_feature / "threat-model.yaml")
    view = engine.merged_view(model, engine.load_baseline(model, rag_feature / "threat-model.yaml"))
    md = engine.render_markdown(model, view, engine.Paths(rag_repo, rag_feature), _cfg(engine, rag_repo))
    assert "| `threat.base-leak` |" in md and "**critical (baseline)**" in md and "| ? |" not in md


def test_open_threat_with_only_risk_blocks_convergence(engine, rag_repo, rag_feature):
    model_path = rag_feature / "threat-model.yaml"
    model = yaml.safe_load(model_path.read_text(encoding="utf-8"))
    t = model["threats"][0]
    t["risk"] = {"likelihood": 90, "impact": 90}
    t["attributes"].pop("severity", None)
    t["attributes"].pop("severity_override", None)
    model_path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")
    vf = rag_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(parents=True)
    vf.write_text(yaml.safe_dump({"verdicts": [{"requirement": "SR-001", "verdict": "missing", "evidence": "none"}]}),
                  encoding="utf-8")
    summary = engine.converge_apply(engine.Paths(rag_repo, rag_feature), _cfg(engine, rag_repo), vf, "c1")
    assert t["id"] in summary["threats"]["open_blocking"]


def test_new_stride_techniques_are_listed(engine):
    (stride,) = engine.profile_catalog(["stride"])
    ids = {t["id"] for t in stride["techniques"]}
    assert {"durability-failure", "signature-domain-confusion", "stale-derived-state", "output-integrity",
            "unsafe-build-configuration", "operational-degradation"} <= ids
