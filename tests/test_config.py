"""Configuration that is silently ignored or contradicts the repository (C16, `config`), archived features, and the
empty patch forms."""
import os
import time

import pytest
import yaml

ROOT = __import__("pathlib").Path(__file__).resolve().parent.parent
FEATURE = "specs/007-rag-assistant"


def _write_config(repo, doc, name="threatspec-config.yml"):
    d = repo / ".specify" / "extensions" / "threatspec"
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(doc if isinstance(doc, str) else yaml.safe_dump(doc), encoding="utf-8")
    return d / name


def _c16(engine, repo, feature):
    findings, _ = engine.run_checks(engine.Paths(repo, feature), engine.load_config(repo))
    return [f for f in findings if f.check == "C16"]


def test_removed_unknown_and_mistyped_keys_are_reported(engine, rag_repo, rag_feature):
    _write_config(rag_repo, {"severity": {"block_on": ["critical"], "matrix": "default"}, "enforcment": "strict",
                             "verification": {"scanners": [], "test_dirs": "tests"}, "model": {"diagram": "plantuml"}})
    summaries = " | ".join(f.summary for f in _c16(engine, rag_repo, rag_feature))
    assert "`severity.matrix`" in summaries and "removed in 0.4.0" in summaries
    assert "`verification.scanners`" in summaries and "removed in 0.5.0" in summaries
    assert "Unknown key `enforcment`" in summaries
    assert "`verification.test_dirs`" in summaries and "must be list" in summaries
    assert "`model.diagram: plantuml`" in summaries


def test_unknown_profile_is_medium(engine, rag_repo, rag_feature):
    _write_config(rag_repo, {"profiles": ["stride", "llmm"]})
    (f,) = [f for f in _c16(engine, rag_repo, rag_feature) if "llmm" in f.summary]
    assert f.severity == "medium"


def test_configured_baseline_that_does_not_exist(engine, rag_repo, rag_feature, capsys):
    assert any("baseline init --link" in f.recommendation for f in _c16(engine, rag_repo, rag_feature))
    (rag_feature / "threat-model.yaml").unlink()
    assert engine.main(["--repo", str(rag_repo), "--feature-dir", FEATURE, "init"]) == 0
    assert "model.baseline is configured" in capsys.readouterr().err
    _write_config(rag_repo, {"model": {"baseline": None}})
    assert not [f for f in _c16(engine, rag_repo, rag_feature) if "baseline" in f.summary]


def test_reinstall_backup_is_detected_and_restored(engine, rag_repo, rag_feature, capsys):
    template = (ROOT / "config-template.yml").read_text(encoding="utf-8")
    live = _write_config(rag_repo, template)
    backup = rag_repo / ".specify" / "extensions" / ".backup" / "threatspec" / "threatspec-config.yml"
    backup.parent.mkdir(parents=True)
    backup.write_text("profiles: [stride, llm, agent]\nverification:\n  test_dirs: [tests, src]\n", encoding="utf-8")
    (f,) = [f for f in _c16(engine, rag_repo, rag_feature) if "reinstall" in f.summary]
    assert f.severity == "medium" and "`profiles`" in f.summary and "config restore" in f.recommendation
    assert engine.main(["--repo", str(rag_repo), "config", "restore", "--dry-run"]) in (0, 1)
    assert "profiles: ['stride'] → ['stride', 'llm', 'agent']" in capsys.readouterr().out
    assert live.read_text(encoding="utf-8") == template
    engine.main(["--repo", str(rag_repo), "config", "restore"])
    assert yaml.safe_load(live.read_text(encoding="utf-8"))["profiles"] == ["stride", "llm", "agent"]
    assert not [f for f in _c16(engine, rag_repo, rag_feature) if "reinstall" in f.summary]


def test_config_check_and_show(engine, rag_repo, capsys):
    _write_config(rag_repo, {"profiles": ["stride"], "model": {"baseline": None}})
    assert engine.main(["--repo", str(rag_repo), "config", "check"]) == 0
    assert "no problems" in capsys.readouterr().out
    assert engine.main(["--repo", str(rag_repo), "config", "show"]) == 0
    out = capsys.readouterr().out
    assert '"validator": "built-in' in out and '"evidence_markers"' in out


def test_paths_json_carries_config_warnings(engine, rag_repo, capsys):
    import json
    _write_config(rag_repo, {"verification": {"scanners": []}})
    engine.main(["--repo", str(rag_repo), "--feature-dir", FEATURE, "paths", "--json"])
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert any("verification.scanners" in w for w in data["CONFIG_WARNINGS"])
    assert "warning: " in captured.err


def test_template_and_defaults_carry_no_unknown_keys(engine):
    template = yaml.safe_load((ROOT / "config-template.yml").read_text(encoding="utf-8"))
    assert engine.config_key_problems(template, "config-template.yml") == []
    defaults = yaml.safe_load((ROOT / "extension.yml").read_text(encoding="utf-8"))["config"]["defaults"]
    assert engine.config_key_problems(defaults, "extension.yml") == []


def test_auto_detection_never_picks_an_archived_feature(engine, rag_repo, monkeypatch):
    archived = rag_repo / "specs" / "archive" / "003-old"
    archived.mkdir(parents=True)
    (archived / "spec.md").write_text("# old\n", encoding="utf-8")
    future = time.time() + 1000
    os.utime(archived / "spec.md", (future, future))  # the newest spec, as after an upgrade touched it
    for var in ("SPECIFY_FEATURE_DIRECTORY", "SPECIFY_FEATURE"):
        monkeypatch.delenv(var, raising=False)
    assert engine.resolve_feature_dir(rag_repo, None).name == "007-rag-assistant"
    # naming it explicitly still works
    assert engine.resolve_feature_dir(rag_repo, "specs/archive/003-old") == archived


@pytest.mark.parametrize("empty", ["threats: {}", "threats: []", "threats:"])
def test_empty_patch_forms_are_accepted(engine, rag_repo, rag_feature, empty):
    patch = rag_feature / "security" / "incoming-threat-model.patch.yaml"
    patch.parent.mkdir(parents=True)
    patch.write_text(empty + "\n", encoding="utf-8")
    assert engine.main(["--repo", str(rag_repo), "--feature-dir", FEATURE, "merge", "--patch", "--dry-run"]) == 0


def test_a_non_list_patch_section_names_the_accepted_forms(engine, rag_repo, rag_feature, capsys):
    patch = rag_feature / "security" / "incoming-threat-model.patch.yaml"
    patch.parent.mkdir(parents=True)
    patch.write_text("threats: threat.x\n", encoding="utf-8")
    assert engine.main(["--repo", str(rag_repo), "--feature-dir", FEATURE, "merge", "--patch", "--dry-run"]) == 1
    assert "`threats: []` for none" in capsys.readouterr().err
