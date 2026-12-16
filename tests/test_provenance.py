"""What a verdict or a record was judged on (commit, working tree, evidence digest), and `ci` requirements before
the first push (`pending-ci`)."""
import json
import shutil
import subprocess
import sys

import pytest
import yaml

FEATURE = "specs/007-rag-assistant"
pytestmark = pytest.mark.skipif(not shutil.which("git"), reason="git not installed")


def _git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                           "-c", "commit.gpgsign=false", *args], check=True, capture_output=True, text=True).stdout


@pytest.fixture
def committed(rag_repo):
    """The fixture repo as a clean git work tree with one ignored artifact directory."""
    (rag_repo / ".gitignore").write_text("target/\n", encoding="utf-8")
    _git(rag_repo, "init", "-q")
    _git(rag_repo, "add", "-A")
    _git(rag_repo, "commit", "-q", "-m", "init")
    return rag_repo


def _cli(engine, repo, *argv):
    return engine.main(["--repo", str(repo), "--feature-dir", FEATURE, *argv])


def _verdicts(feature, *entries):
    vf = feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(parents=True, exist_ok=True)
    vf.write_text(yaml.safe_dump({"verdicts": list(entries)}), encoding="utf-8")
    return vf


def _set_method(feature, rid, method):
    path = feature / "threat-model.yaml"
    model = yaml.safe_load(path.read_text(encoding="utf-8"))
    for r in model["requirements"]:
        if r["id"] == rid:
            r["method"] = method
    path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")


def test_untracked_source_makes_the_tree_modified_but_ignored_and_planning_files_do_not(engine, committed):
    state = engine.worktree_state(committed)
    assert state["dirty"] is False and state["digest"] is None and state["commit"]
    # ignored build output and planning artifacts never count
    (committed / "target").mkdir()
    (committed / "target" / "out.bin").write_text("x", encoding="utf-8")
    (committed / FEATURE / "security").mkdir(parents=True)
    (committed / FEATURE / "security" / "converge-scan.json").write_text("{}", encoding="utf-8")
    assert engine.worktree_state(committed)["dirty"] is False
    # an untracked integration test is what Cargo would build
    (committed / "tests" / "test_new.py").write_text("def test_new():\n    assert 1\n", encoding="utf-8")
    state = engine.worktree_state(committed)
    assert state["dirty"] is True and state["changed"] == ["tests/test_new.py"]
    assert state["digest"].startswith("sha256:")
    # the digest follows content, not only paths
    (committed / "tests" / "test_new.py").write_text("def test_new():\n    assert 2\n", encoding="utf-8")
    assert engine.worktree_state(committed)["digest"] != state["digest"]


def test_verdict_on_a_modified_tree_records_base_digest_and_evidence_hash(engine, committed):
    feature = committed / FEATURE
    (committed / "tests" / "test_new.py").write_text("def test_limit():\n    assert True\n", encoding="utf-8")
    vf = _verdicts(feature, {"requirement": "SR-002", "verdict": "verified", "method": "test",
                             "evidence": "tests/test_new.py::test_limit"})
    summary = engine.converge_apply(engine.Paths(committed, feature), engine.load_config(committed), vf, None,
                                    only=["SR-002"])
    head = _git(committed, "rev-parse", "--short", "HEAD").strip()
    assert summary["worktree"]["state"] == "modified" and summary["worktree"]["changed"] == ["tests/test_new.py"]
    model = yaml.safe_load((feature / "threat-model.yaml").read_text(encoding="utf-8"))
    (entry,) = [v for v in model["verification"] if v["requirement"] == "SR-002"]
    assert entry["commit"] == head and entry["worktree"] == "modified"
    assert entry["worktree_digest"] == summary["worktree"]["digest"]
    assert len(entry["evidence_sha256"]) == 64
    report = (feature / "security" / "convergence-report.md").read_text(encoding="utf-8")
    assert f"base `{head}`, working tree modified (1 path" in report and "- `tests/test_new.py`" in report
    assert engine.schema_validate(model) == []


def test_record_on_a_modified_tree_is_current_only_while_the_tree_is_identical(engine, committed, capsys):
    feature = committed / FEATURE
    (committed / "src" / "limits.py").write_text("LIMIT = 10\n", encoding="utf-8")  # untracked module
    assert _cli(engine, committed, "record", "--requirement", "SR-002", "--", sys.executable, "-c", "pass") == 0
    assert "modified working tree" in capsys.readouterr().err
    rec = json.loads(next((feature / "security" / "records").glob("*.json")).read_text())
    assert rec["dirty"] is True and rec["changed"] == ["src/limits.py"] and rec["worktree_digest"].startswith("sha256:")
    paths = engine.Paths(committed, feature)
    assert engine.records_for(paths, "SR-002")[0]["current"] is True
    (committed / "src" / "limits.py").write_text("LIMIT = 11\n", encoding="utf-8")
    assert engine.records_for(paths, "SR-002")[0]["current"] is False


def test_ci_record_is_current_only_on_a_clean_tree(engine, committed):
    feature = committed / FEATURE
    assert _cli(engine, committed, "record", "--requirement", "SR-002", "--ci-url", "https://ci/1", "--result", "pass") == 0
    paths = engine.Paths(committed, feature)
    assert engine.records_for(paths, "SR-002")[0]["current"] is True
    (committed / "src" / "new.py").write_text("x = 1\n", encoding="utf-8")
    assert engine.records_for(paths, "SR-002")[0]["current"] is False


def test_pending_ci_converges_everything_else_without_tasks(engine, committed):
    feature = committed / FEATURE
    _set_method(feature, "SR-002", "ci")
    _git(committed, "commit", "-qam", "method ci")
    assert _cli(engine, committed, "record", "--requirement", "SR-002", "--", sys.executable, "-c", "pass") == 0
    rec = next((feature / "security" / "records").glob("*.json")).relative_to(committed).as_posix()
    tasks_before = (feature / "tasks.md").read_text(encoding="utf-8")
    vf = _verdicts(feature,
                   {"requirement": "SR-001", "verdict": "verified", "method": "test",
                    "evidence": "tests/agent/test_prompt_injection.py::test_corpus_injection_blocked"},
                   {"requirement": "SR-002", "verdict": "pending-ci", "method": "ci", "evidence": rec},
                   {"requirement": "SR-003", "verdict": "verified", "method": "test", "evidence": "tests/x.py::t"})
    paths, cfg = engine.Paths(committed, feature), engine.load_config(committed)
    summary = engine.converge_apply(paths, cfg, vf, None)
    assert summary["status"] == "PENDING CI" and summary["requirements"]["pending_ci"] == ["SR-002"]
    assert summary["appended_tasks"] == [] and (feature / "tasks.md").read_text(encoding="utf-8") == tasks_before
    assert engine.EXIT_FOR_STATUS[summary["status"]] == 3
    board = engine.scoreboard(summary)
    assert "pending CI                      1   SR-002" in board and "--ci-url <run-url>" in board
    model = yaml.safe_load((feature / "threat-model.yaml").read_text(encoding="utf-8"))
    (entry,) = [v for v in model["verification"] if v["requirement"] == "SR-002"]
    assert entry["result"] == "pending" and entry["verdict"] == "pending-ci"
    assert engine.schema_validate(model) == []


def test_pending_ci_is_refused_for_other_methods_and_for_ci_records(engine, committed):
    feature = committed / FEATURE
    paths, cfg = engine.Paths(committed, feature), engine.load_config(committed)
    vf = _verdicts(feature, {"requirement": "SR-002", "verdict": "pending-ci", "evidence": "x.json"})
    with pytest.raises(SystemExit, match="only for a requirement with method: ci"):
        engine.converge_apply(paths, cfg, vf, None, only=["SR-002"])
    _set_method(feature, "SR-002", "ci")
    assert _cli(engine, committed, "record", "--requirement", "SR-002", "--ci-url", "https://ci/1", "--result", "pass") == 0
    rec = next((feature / "security" / "records").glob("*.json")).relative_to(committed).as_posix()
    vf = _verdicts(feature, {"requirement": "SR-002", "verdict": "pending-ci", "evidence": rec})
    with pytest.raises(SystemExit, match="judge it 'verified'"):
        engine.converge_apply(paths, cfg, vf, None, only=["SR-002"])


def test_a_failed_record_is_named_as_the_cause(engine, committed):
    feature = committed / FEATURE
    _set_method(feature, "SR-002", "scan")
    assert _cli(engine, committed, "record", "--requirement", "SR-002", "--", sys.executable, "-c",
                "import sys; sys.exit(4)") == 1
    rec = next((feature / "security" / "records").glob("*.json")).relative_to(committed).as_posix()
    vf = _verdicts(feature, {"requirement": "SR-002", "verdict": "verified", "method": "scan", "evidence": rec})
    with pytest.raises(SystemExit, match=r"the recorded run failed \(exit 4\)"):
        engine.converge_apply(engine.Paths(committed, feature), engine.load_config(committed), vf, None, only=["SR-002"])


@pytest.mark.parametrize("pointer, msg", [
    ("tests/missing.py::t", "does not exist"),
    ("tests/x.py::test_not_there", "names 'test_not_there', which does not occur"),
    ("tests/x.py:99", "points past the end"),
    ("../outside.py::t", "outside the repository"),
])
def test_positive_verdicts_must_cite_real_evidence(engine, committed, pointer, msg):
    feature = committed / FEATURE
    (committed.parent / "outside.py").write_text("def t(): pass\n", encoding="utf-8")
    vf = _verdicts(feature, {"requirement": "SR-002", "verdict": "verified", "method": "test", "evidence": pointer})
    with pytest.raises(SystemExit, match=msg):
        engine.converge_apply(engine.Paths(committed, feature), engine.load_config(committed), vf, None, only=["SR-002"])


def test_rust_module_path_pointer_names_the_last_segment(engine, committed):
    feature = committed / FEATURE
    (committed / "src" / "verify.rs").write_text(
        "pub fn verify() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn rejects_forged() {}\n}\n", encoding="utf-8")
    vf = _verdicts(feature, {"requirement": "SR-002", "verdict": "verified", "method": "test",
                             "evidence": "src/verify.rs::tests::rejects_forged"})
    summary = engine.converge_apply(engine.Paths(committed, feature), engine.load_config(committed), vf, None,
                                    only=["SR-002"])
    assert "SR-002" in summary["requirements"]["verified"]


def test_scoreboard_names_drifted_sections_and_rehash(engine, committed):
    feature = committed / FEATURE
    assert _cli(engine, committed, "rehash") == 0  # records per-section hashes
    spec = feature / "spec.md"
    spec.write_text(spec.read_text(encoding="utf-8") + "\n## Edge Cases\n\n- A reworded edge case.\n", encoding="utf-8")
    vf = _verdicts(feature, {"requirement": "SR-002", "verdict": "missing", "evidence": "none"})
    summary = engine.converge_apply(engine.Paths(committed, feature), engine.load_config(committed), vf, None,
                                    only=["SR-002"])
    board = engine.scoreboard(summary)
    assert "Planning drift                  yes   spec.md" in board
    assert "threatspec.sh rehash --feature-dir specs/007-rag-assistant" in board
    (d,) = summary["drift_details"]
    assert d["path"] == "spec.md" and any("Edge Cases" in x for x in d["sections"])
    assert "Only wording sections changed" in d["advice"]
    assert "rehash" in (feature / "security" / "convergence-report.md").read_text(encoding="utf-8")
