"""Feature resolution, global options, baselines, and the converge/verification regressions fixed in 0.3.2."""
import json

import pytest
import yaml

FEATURE = "specs/007-rag-assistant"


def _model(rag_feature):
    return yaml.safe_load((rag_feature / "threat-model.yaml").read_text(encoding="utf-8"))


def _save(rag_feature, model):
    (rag_feature / "threat-model.yaml").write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")


def _verdicts(rag_feature, verdicts):
    vf = rag_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(exist_ok=True)
    vf.write_text(yaml.safe_dump({"verdicts": verdicts}, sort_keys=False), encoding="utf-8")
    return vf


# --------------------------------------------------------------------------- converge keeps open blocking threats

def test_second_converge_still_reports_open_blocking_threat(engine, rag_repo, rag_feature):
    paths, cfg = engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo)
    vf = _verdicts(rag_feature, [{"requirement": r, "verdict": "missing", "evidence": "none"}
                                 for r in ("SR-001", "SR-002", "SR-003")])
    first = engine.converge_apply(paths, cfg, vf, commit="c1")
    second = engine.converge_apply(paths, cfg, vf, commit="c2")
    for run in (first, second):
        assert run["threats"]["open_blocking"] == ["threat.rag-poisoning"]
        assert run["status"] == "NOT CONVERGED"
    assert first["appended_tasks"] and second["appended_tasks"] == []
    assert "threat.rag-poisoning" in second["already_open_tasks_for"]
    assert "open blocking                   1" in engine.scoreboard(second)


# --------------------------------------------------------------------------- latest verdict wins

def test_later_partial_verdict_overrides_earlier_verified(engine, rag_repo, rag_feature):
    model = _model(rag_feature)
    model["verification"] = [
        {"id": "verification.sr-001.a", "requirement": "SR-001", "method": "test", "evidence": "tests/a.py",
         "result": "pass", "verdict": "verified", "verified_at": "2026-11-01T00:00:00Z"},
        {"id": "verification.sr-001.b", "requirement": "SR-001", "method": "review", "evidence": "src/a.py",
         "result": "partial", "verdict": "partial", "verified_at": "2026-11-02T00:00:00Z"},
        # an older entry with only a result still counts by it
        {"id": "verification.sr-003.a", "requirement": "SR-003", "method": "test", "evidence": "tests/b.py",
         "result": "pass", "verified_at": "2026-11-01T00:00:00Z"},
    ]
    _save(rag_feature, model)
    paths, cfg = engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo)
    _, metrics = engine.run_checks(paths, cfg)
    assert metrics["requirements_verified"] == 1
    cov = {r["id"]: r for r in engine.coverage(paths, cfg)["requirements"]}
    assert cov["SR-001"]["verified"] is False and cov["SR-003"]["verified"] is True
    view = engine.merged_view(model, None)
    md = engine.render_markdown(model, view, paths, cfg)
    assert "### SR-001 (P1) — not verified (latest: partial)" in md
    assert "### SR-003" in md and "— verified" in md.split("### SR-003", 1)[1].split("\n", 1)[0]


def test_verdict_with_contradicting_result_is_refused(engine, rag_repo, rag_feature):
    paths, cfg = engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo)
    vf = _verdicts(rag_feature, [{"requirement": "SR-001", "verdict": "partial", "result": "pass", "evidence": "x"}])
    with pytest.raises(SystemExit, match="contradicts"):
        engine.converge_apply(paths, cfg, vf, commit="c1")


# --------------------------------------------------------------------------- --feature-dir anywhere, feature.json

@pytest.mark.parametrize("argv", [
    ["paths"], ["validate"], ["check", "--format", "json"], ["coverage"], ["render", "--no-spec"],
    ["converge-scan"], ["rehash", "--dry-run"], ["techniques"],
])
@pytest.mark.parametrize("position", ["before", "after"])
def test_feature_dir_is_honoured_before_and_after_the_subcommand(engine, rag_repo, capsys, argv, position):
    other = rag_repo / "specs" / "001-decoy"
    other.mkdir()
    (other / "spec.md").write_text("# decoy\n", encoding="utf-8")  # newest spec: picked if the option were lost
    opts = ["--repo", str(rag_repo), "--feature-dir", FEATURE]
    code = engine.main(opts + argv if position == "before" else argv[:1] + opts + argv[1:])
    err = capsys.readouterr().err
    assert code in (0, 1, 2)
    if argv[0] != "techniques":
        assert f"feature: {FEATURE} (from --feature-dir)" in err


def test_feature_json_may_point_into_the_archive(engine, rag_repo, monkeypatch):
    archived = rag_repo / "specs" / "archive" / "003-old"
    archived.mkdir(parents=True)
    (archived / "spec.md").write_text("# old\n", encoding="utf-8")
    (rag_repo / ".specify" / "feature.json").write_text(json.dumps({"feature_directory": "specs/archive/003-old"}))
    monkeypatch.delenv("SPECIFY_FEATURE_DIRECTORY", raising=False)
    assert engine.resolve_feature_dir(rag_repo, None) == archived
    assert engine.FEATURE_SOURCE["how"] == "feature.json"
    assert engine.feature_paths(rag_repo)["003-old"] == archived


def test_feature_json_naming_a_missing_directory_fails_loudly(engine, rag_repo, monkeypatch):
    (rag_repo / ".specify" / "feature.json").write_text(json.dumps({"feature_directory": "specs/archive/gone"}))
    monkeypatch.delenv("SPECIFY_FEATURE_DIRECTORY", raising=False)
    with pytest.raises(SystemExit, match="feature.json names specs/archive/gone"):
        engine.resolve_feature_dir(rag_repo, None)


def test_specify_feature_directory_env_wins_over_feature_json(engine, rag_repo, monkeypatch):
    (rag_repo / ".specify" / "feature.json").write_text(json.dumps({"feature_directory": "specs/nope"}))
    monkeypatch.setenv("SPECIFY_FEATURE_DIRECTORY", FEATURE)
    assert engine.resolve_feature_dir(rag_repo, None) == rag_repo / FEATURE
    assert engine.FEATURE_SOURCE["how"] == "SPECIFY_FEATURE_DIRECTORY"


def test_missing_feature_dir_option_fails_loudly(engine, rag_repo):
    with pytest.raises(SystemExit, match="--feature-dir names specs/nope"):
        engine.main(["--repo", str(rag_repo), "check", "--feature-dir", "specs/nope"])


# --------------------------------------------------------------------------- malformed sources never crash

def test_malformed_sources_do_not_crash_merge_converge_or_rehash(engine, rag_repo, rag_feature, capsys):
    model = _model(rag_feature)
    model["threatspec"]["sources"] = ["spec.md", {"path": "plan.md", "sha256": "0" * 64}]
    _save(rag_feature, model)
    assert engine.dump_yaml(model)
    patch = rag_feature / "security" / "incoming-threat-model.yaml"
    patch.parent.mkdir(exist_ok=True)
    patch.write_text(yaml.safe_dump({"mitigations": [{"id": "mitigation.rate-limit-ask", "name": "Rate limit"}]}))
    opts = ["--repo", str(rag_repo), "--feature-dir", FEATURE]
    assert engine.main(opts + ["merge", "--patch", "--incoming", str(patch)]) == 0
    assert all(isinstance(s, dict) for s in _model(rag_feature)["threatspec"]["sources"])
    vf = _verdicts(rag_feature, [{"requirement": "SR-001", "verdict": "missing", "evidence": "none"}])
    assert engine.main(opts + ["converge-apply", "--verdicts", str(vf), "--commit", "c1"]) == 1
    model = _model(rag_feature)
    model["threatspec"]["sources"] = ["spec.md"]
    _save(rag_feature, model)
    assert engine.main(opts + ["rehash"]) == 0
    assert all(isinstance(s, dict) for s in _model(rag_feature)["threatspec"]["sources"])


# --------------------------------------------------------------------------- baseline

def test_baseline_init_promote_and_inherit_dispositions(engine, rag_repo, rag_feature, capsys):
    model = _model(rag_feature)
    model["threatspec"]["extends"] = None
    _save(rag_feature, model)
    opts = ["--repo", str(rag_repo)]
    assert engine.main(opts + ["baseline", "init"]) == 0
    base = rag_repo / ".specify" / "memory" / "threat-model.yaml"
    assert base.exists() and engine.main(["validate", str(base)]) == 0
    assert engine.main(opts + ["baseline", "promote", "--feature-dir", FEATURE, "disposition:model-supply-chain",
                               "actor.content-author"]) == 0
    model, baseline = _model(rag_feature), yaml.safe_load(base.read_text())
    assert model["threatspec"]["extends"] == "../../.specify/memory/threat-model.yaml"
    assert [d["technique"] for d in baseline["threatspec"]["dispositions"]] == ["model-supply-chain"]
    assert "model-supply-chain" not in [d["technique"] for d in model["threatspec"]["dispositions"]]
    paths, cfg = engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo)
    findings, _ = engine.run_checks(paths, cfg)
    assert not [f for f in findings if f.check in ("C1", "C2")]
    states = {t["technique"]: t["state"] for t in engine.coverage(paths, cfg)["techniques"]}
    assert states["model-supply-chain"] == "not-applicable (baseline)"


def test_inherited_not_applicable_disposition_is_checked_against_feature_surfaces(engine, rag_repo, rag_feature):
    engine.main(["--repo", str(rag_repo), "baseline", "init", "--link"])
    base = rag_repo / ".specify" / "memory" / "threat-model.yaml"
    b = yaml.safe_load(base.read_text())
    b["threatspec"]["dispositions"] = [
        {"technique": "injection", "disposition": "not-applicable", "reason": "no input"},
        {"technique": "tool-misuse", "disposition": "not-applicable", "reason": "no tools"},  # the feature threatens it
    ]
    base.write_text(yaml.safe_dump(b))
    findings, _ = engine.run_checks(engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo))
    c11 = [f for f in findings if f.check == "C11"]
    assert [f.location.rsplit("/", 1)[1] for f in c11] == ["injection"]
    assert "inherited from the baseline" in c11[0].summary
    assert not [f for f in findings if f.check == "C13"]  # an inherited disposition never raises C13


def test_promote_renames_a_clashing_entry_and_refuses_dangling_references(engine, rag_repo, rag_feature, capsys):
    opts = ["--repo", str(rag_repo)]
    engine.main(opts + ["baseline", "init"])
    base = rag_repo / ".specify" / "memory" / "threat-model.yaml"
    b = yaml.safe_load(base.read_text())
    b["threatspec"]["actors"] = [{"id": "actor.employee", "name": "Staff", "trust": "trusted"}]
    base.write_text(yaml.safe_dump(b))
    # a mitigation names a feature-only threat: the baseline would dangle
    assert engine.main(opts + ["baseline", "promote", "--feature-dir", FEATURE, "mitigation.rate-limit-ask"]) == 1
    assert "promote that entry too" in capsys.readouterr().err
    assert engine.main(opts + ["baseline", "promote", "--feature-dir", FEATURE, "actor.employee"]) == 0
    assert "actor.employee → actor.employee-2" in capsys.readouterr().out
    model = _model(rag_feature)
    assert "actor.employee" not in json.dumps(model["threats"]).replace("actor.employee-2", "")
    assert engine.main(opts + ["baseline", "promote", "--feature-dir", FEATURE, "SR-001"]) == 1
    assert "stay feature-local" in capsys.readouterr().err


def test_missing_baseline_is_a_finding_and_repo_relative_extends_resolves(engine, rag_repo, rag_feature):
    model = _model(rag_feature)
    model["threatspec"]["extends"] = ".specify/memory/threat-model.yaml"
    _save(rag_feature, model)
    paths, cfg = engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo)
    findings, _ = engine.run_checks(paths, cfg)
    assert any(f.check == "C2" and "does not exist" in f.summary for f in findings)
    engine.main(["--repo", str(rag_repo), "baseline", "init"])
    findings, _ = engine.run_checks(paths, cfg)
    assert not any(f.check == "C2" for f in findings)


# --------------------------------------------------------------------------- C13, unknown keys

def test_c13_technique_dispositioned_and_threatened(engine, rag_repo, rag_feature):
    model = _model(rag_feature)
    model["threatspec"]["dispositions"].append({"technique": "tool-misuse", "disposition": "no-threat-detected",
                                               "reason": "checked"})
    _save(rag_feature, model)
    findings, _ = engine.run_checks(engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo))
    c13 = [f for f in findings if f.check == "C13"]
    assert len(c13) == 1 and c13[0].severity == "medium" and "threat.unconfirmed-ticket" in c13[0].summary


def test_flow_style_comma_in_a_name_is_refused_naming_the_key(engine, rag_repo, rag_feature, capsys):
    patch = rag_feature / "security" / "incoming-threat-model.yaml"
    patch.parent.mkdir(exist_ok=True)
    patch.write_text("threats:\n  - {id: threat.rag-poisoning, name: Poisoned corpus, read and write}\n")
    code = engine.main(["--repo", str(rag_repo), "--feature-dir", FEATURE, "merge", "--patch", "--incoming", str(patch)])
    assert code == 1
    assert "threats[threat.rag-poisoning]: unknown key 'read and write'" in capsys.readouterr().err


def test_verdict_with_split_free_text_is_refused(engine, rag_repo, rag_feature):
    vf = rag_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(exist_ok=True)
    vf.write_text("verdicts:\n  - {requirement: SR-001, verdict: missing, evidence: none, justification: no test, no gate}\n")
    with pytest.raises(SystemExit, match="unknown key"):
        engine.converge_apply(engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo), vf, commit="c1")


def test_promoting_the_same_mitigation_from_two_features_keeps_one(engine, rag_repo, rag_feature):
    model = {"threatspec": {"actors": []}, "threats": [{"id": "threat.t", "name": "T", "categories": ["Tampering"],
                                                        "risk": {"likelihood": 1, "impact": 1}, "attributes": {"status": "open"}}],
             "mitigations": [{"id": "mitigation.m", "name": "M",
                              "attributes": {"threats": ["threat.t"], "requirements": ["SR-001"]}}],
             "requirements": [{"id": "SR-001", "statement": "x", "mitigations": ["mitigation.m"]}]}
    baseline = {"threatspec": {}}
    _, baseline, renames, errors = engine.baseline_promote(model, baseline, ["threat.t", "mitigation.m"])
    assert not errors and not renames
    _, baseline, renames, errors = engine.baseline_promote(model, baseline, ["threat.t", "mitigation.m"])
    assert not errors and not renames
    assert [m["id"] for m in baseline["mitigations"]] == ["mitigation.m"]


def test_wildcard_and_named_disposition_together(engine, rag_repo, rag_feature):
    model = _model(rag_feature)
    _, baseline, _, errors = engine.baseline_promote(model, {"threatspec": {}},
                                                     ["disposition:*", "disposition:model-supply-chain"])
    assert not errors and len(baseline["threatspec"]["dispositions"]) == 2


def test_patch_may_null_out_an_existing_extension_attribute(engine, rag_repo, rag_feature, capsys):
    model = _model(rag_feature)
    model["threats"][0]["attributes"]["x_ticket"] = "SEC-1"
    _save(rag_feature, model)
    tid = model["threats"][0]["id"]
    patch = rag_feature / "security" / "incoming-threat-model.yaml"
    patch.parent.mkdir(exist_ok=True)
    patch.write_text(yaml.safe_dump({"threats": [{"id": tid, "attributes": {"x_ticket": None}}]}))
    assert engine.main(["--repo", str(rag_repo), "--feature-dir", FEATURE, "merge", "--patch", "--incoming", str(patch)]) == 0
    assert "x_ticket" not in {t["id"]: t for t in _model(rag_feature)["threats"]}[tid]["attributes"]


def test_techniques_ignores_a_stale_feature_json(engine, rag_repo, monkeypatch, capsys):
    (rag_repo / ".specify" / "feature.json").write_text(json.dumps({"feature_directory": "specs/gone"}))
    monkeypatch.delenv("SPECIFY_FEATURE_DIRECTORY", raising=False)
    assert engine.main(["--repo", str(rag_repo), "techniques"]) == 0


def test_extends_outside_the_repository_is_refused(engine, rag_repo, rag_feature, tmp_path):
    outside = tmp_path / "elsewhere.yaml"
    outside.write_text(yaml.safe_dump({"threatspec": {}, "assets": [{"id": "asset.secret", "name": "s"}]}))
    model = _model(rag_feature)
    model["threatspec"]["extends"] = str(outside)
    _save(rag_feature, model)
    paths, cfg = engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo)
    assert engine.load_baseline(model, paths.model) is None
    findings, _ = engine.run_checks(paths, cfg)
    assert any(f.check == "C2" and "outside the repository" in f.summary for f in findings)
