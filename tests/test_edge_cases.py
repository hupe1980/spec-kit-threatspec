"""Edge cases found in review of 0.5.0: a project inside a larger git repository, a pending-ci requirement behind a
blocking threat, Rust test and feature detection, and configuration or model files the engine cannot parse."""
import shutil
import subprocess
import sys

import pytest
import yaml

FEATURE = "specs/007-rag-assistant"
needs_git = pytest.mark.skipif(not shutil.which("git"), reason="git not installed")


def _git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                           "-c", "commit.gpgsign=false", *args], check=True, capture_output=True, text=True).stdout


# --------------------------------------------------------------------------- monorepo

@needs_git
def test_worktree_state_in_a_project_below_the_git_top_level(engine, rag_repo, tmp_path):
    top = tmp_path / "mono"
    shutil.copytree(rag_repo, top / "app")
    (top / "README.md").write_text("mono\n", encoding="utf-8")
    _git(top, "init", "-q")
    _git(top, "add", "-A")
    _git(top, "commit", "-q", "-m", "init")
    app = top / "app"
    # converge's own writes under the project's specs/ never make the tree modified
    (app / FEATURE / "security").mkdir(parents=True, exist_ok=True)
    (app / FEATURE / "security" / "x.json").write_text("{}", encoding="utf-8")
    (top / "README.md").write_text("changed outside the project\n", encoding="utf-8")
    assert engine.worktree_state(app)["dirty"] is False
    # a change in the project is listed relative to the project and hashed by content
    (app / "tests" / "x.py").write_text("def t(): assert 1\n", encoding="utf-8")
    first = engine.worktree_state(app)
    assert first["changed"] == ["tests/x.py"]
    (app / "tests" / "x.py").write_text("def t(): assert 2\n", encoding="utf-8")
    assert engine.worktree_state(app)["digest"] != first["digest"]


# --------------------------------------------------------------------------- pending-ci behind a blocking threat

@needs_git
def test_pending_ci_on_a_critical_threat_does_not_block(engine, rag_repo):
    feature = rag_repo / FEATURE
    path = feature / "threat-model.yaml"
    model = yaml.safe_load(path.read_text(encoding="utf-8"))
    for r in model["requirements"]:
        if r["id"] == "SR-001":
            r["method"] = "ci"
    path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")
    _git(rag_repo, "init", "-q")
    _git(rag_repo, "add", "-A")
    _git(rag_repo, "commit", "-q", "-m", "init")
    argv = ["--repo", str(rag_repo), "--feature-dir", FEATURE]
    assert engine.main([*argv, "record", "--requirement", "SR-001", "--", sys.executable, "-c", "pass"]) == 0
    rec = next((feature / "security" / "records").glob("*.json")).relative_to(rag_repo).as_posix()
    vf = feature / "security" / "verdicts.yaml"
    vf.write_text(yaml.safe_dump({"verdicts": [
        {"requirement": "SR-001", "verdict": "pending-ci", "method": "ci", "evidence": rec},
        {"requirement": "SR-002", "verdict": "verified", "method": "test", "evidence": "tests/x.py::t"},
        {"requirement": "SR-003", "verdict": "verified", "method": "test", "evidence": "tests/x.py::t"}]}),
        encoding="utf-8")
    tasks_before = (feature / "tasks.md").read_text(encoding="utf-8")
    summary = engine.converge_apply(engine.Paths(rag_repo, feature), engine.load_config(rag_repo), vf, None)
    assert summary["status"] == "PENDING CI", summary["threats"]
    assert summary["threats"]["open_blocking"] == [] and summary["threats"]["pending_ci"]
    assert (feature / "tasks.md").read_text(encoding="utf-8") == tasks_before
    assert "waiting on CI" in engine.scoreboard(summary)


def test_pending_ci_rejects_a_contradicting_result(engine, rag_repo, rag_feature):
    path = rag_feature / "threat-model.yaml"
    model = yaml.safe_load(path.read_text(encoding="utf-8"))
    model["requirements"][0]["method"] = "ci"
    path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")
    vf = rag_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(parents=True, exist_ok=True)
    vf.write_text(yaml.safe_dump({"verdicts": [{"requirement": "SR-001", "verdict": "pending-ci", "result": "fail",
                                                "evidence": "tests/x.py::t"}]}), encoding="utf-8")
    with pytest.raises(SystemExit, match="contradicts verdict 'pending-ci'"):
        engine.converge_apply(engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo), vf, "c1")


# --------------------------------------------------------------------------- Rust

@pytest.mark.parametrize("attr, test", [
    ("#[cfg(test)]", True), ("#[cfg(all(test, feature = \"x\"))]", True), ("#[cfg(any(test, doc))]", False),
    ("#[cfg(any(test, all(test, unix)))]", True), ("#[cfg(not(test))]", False),
    ("#[cfg(all(not(test), feature = \"x\"))]", False), ("#[cfg(all(feature = \"a\", not(test)))]", False),
    ("#[cfg_attr(test, derive(Debug))]", False),
])
def test_cfg_predicates_are_parsed_not_pattern_matched(engine, attr, test):
    (item,) = engine.rust_cfg_items(f"{attr}\nmod m {{}}\n") or [{"test": False}]
    assert item["test"] is test


def test_a_cfg_test_import_does_not_make_the_file_test_code(engine, rag_repo):
    (rag_repo / "src" / "lib.rs").write_text(
        "#[cfg(test)]\nuse mockall::automock;\n// enforces SR-001\npub fn guard() { let s = \"}\"; let c = '{'; }\n"
        "/* } */\n#[cfg(test)]\nmod tests {\n    // SR-002\n    #[test]\n    fn t() { if true { } }\n}\n"
        "// SR-003 after the test module is production code again\npub fn after() {}\n", encoding="utf-8")
    cfg = engine.load_config(rag_repo)
    assert "src/lib.rs" not in engine.find_evidence(rag_repo, "SR-001", cfg, [])["test_files"]
    assert "src/lib.rs" in engine.find_evidence(rag_repo, "SR-002", cfg, [])["test_files"]
    assert "src/lib.rs" not in engine.find_evidence(rag_repo, "SR-003", cfg, [])["test_files"]


def test_out_of_line_test_module_is_a_test_source(engine, rag_repo):
    src = rag_repo / "src"
    (src / "lib.rs").write_text("pub mod store;\n", encoding="utf-8")
    (src / "store.rs").write_text("pub fn put() {}\n#[cfg(test)]\nmod tests;\n", encoding="utf-8")
    (src / "store").mkdir()
    (src / "store" / "tests.rs").write_text("// SR-002\n#[test]\nfn t() {}\n", encoding="utf-8")
    (src / "store" / "helpers.rs").write_text("// SR-003 is production code\n", encoding="utf-8")
    cfg = engine.load_config(rag_repo)
    assert "src/store/tests.rs" in engine.find_evidence(rag_repo, "SR-002", cfg, [])["test_files"]
    assert "src/store/helpers.rs" not in engine.find_evidence(rag_repo, "SR-003", cfg, [])["test_files"]


def test_feature_gating_ignores_cfg_attr_and_not_and_is_located(engine, rag_repo):
    (rag_repo / "tests" / "a.rs").write_text(
        '#[cfg_attr(feature = "serde", derive(Debug))]\nstruct S;\n#[cfg(not(feature = "slow"))]\n#[test]\n'
        'fn quick() {} // SR-002\n\n/// SR-003: the slow path\n#[cfg(feature = "slow")]\n#[test]\nfn slow() {}\n'
        '#[cfg(feature = "fast")]\nfn fast() {} // SR-004\n', encoding="utf-8")
    cfg = engine.load_config(rag_repo)
    assert engine.find_evidence(rag_repo, "SR-002", cfg, [])["feature_gated"] == []
    assert engine.find_evidence(rag_repo, "SR-003", cfg, [])["feature_gated"] == [{"path": "tests/a.rs",
                                                                                    "features": ["slow"]}]
    assert engine.find_evidence(rag_repo, "SR-004", cfg, [])["feature_gated"] == [{"path": "tests/a.rs",
                                                                                    "features": ["fast"]}]


def test_cargo_test_target_outside_the_repository_is_skipped(engine, rag_repo):
    (rag_repo / "Cargo.toml").write_text('[[test]]\nname = "x"\npath = "/elsewhere/x.rs"\nrequired-features = ["a"]\n'
                                         '[[test]]\nname = "y"\nrequired-features = ["b"]\n', encoding="utf-8")
    assert engine.cargo_required_features(rag_repo) == {"tests/y.rs": ["b"]}


# --------------------------------------------------------------------------- unparsable files

def test_paths_survives_a_broken_model(engine, rag_repo, capsys):
    (rag_repo / FEATURE / "threat-model.yaml").write_text("threats: [unclosed\n", encoding="utf-8")
    assert engine.main(["--repo", str(rag_repo), "--feature-dir", FEATURE, "paths", "--json"]) == 0
    assert '"MODEL"' in capsys.readouterr().out


def _config_dir(repo):
    d = repo / ".specify" / "extensions" / "threatspec"
    d.mkdir(parents=True, exist_ok=True)
    return d


def test_config_check_reports_an_unparsable_configuration(engine, rag_repo, capsys):
    (_config_dir(rag_repo) / "threatspec-config.yml").write_text("profiles: [stride\n", encoding="utf-8")
    assert engine.main(["--repo", str(rag_repo), "config", "check"]) == 1
    assert "HIGH" in capsys.readouterr().out
    assert engine.main(["--repo", str(rag_repo), "--feature-dir", FEATURE, "paths", "--json"]) == 0


def test_mistyped_baseline_and_broken_backup_are_findings_not_crashes(engine, rag_repo, rag_feature):
    template = engine.EXT_ROOT / "config-template.yml"
    (_config_dir(rag_repo) / "threatspec-config.yml").write_bytes(template.read_bytes())
    backup = rag_repo / engine.CONFIG_BACKUP
    backup.parent.mkdir(parents=True)
    backup.write_text("profiles: [stride\n", encoding="utf-8")
    cfg = engine.load_config(rag_repo)
    cfg["model"]["baseline"] = 5
    problems = engine.config_problems(rag_repo, cfg)
    assert any("backup is not valid YAML" in summary for _, _, summary, _ in problems)
    (_config_dir(rag_repo) / "threatspec-config.yml").write_text("model:\n  baseline: 5\n", encoding="utf-8")
    findings, _ = engine.run_checks(engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo))
    assert any(f.check == "C16" and "model.baseline" in f.summary for f in findings)


@needs_git
@pytest.mark.parametrize("pattern, ignored", [("specs/", True), ("specs/*", True), ("specs/**", True),
                                              ("/specs", True), ("other/", False)])
def test_specs_ignored_recognises_every_common_pattern(engine, rag_repo, pattern, ignored):
    _git(rag_repo, "init", "-q")
    (rag_repo / ".gitignore").write_text(pattern + "\n", encoding="utf-8")
    assert engine.specs_ignored(rag_repo) is ignored


@needs_git
def test_tracked_specs_are_not_ignored(engine, rag_repo):
    _git(rag_repo, "init", "-q")
    _git(rag_repo, "add", "-A")
    (rag_repo / ".gitignore").write_text("specs/*\n", encoding="utf-8")
    assert engine.specs_ignored(rag_repo) is False
