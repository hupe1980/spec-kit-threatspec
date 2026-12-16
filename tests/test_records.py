"""`record`: a command's outcome (or a CI run) as evidence, and requirements proven by one."""
import json
import sys

import pytest
import yaml

FEATURE = "specs/007-rag-assistant"


def _cli(engine, repo, *argv):
    return engine.main(["--repo", str(repo), "--feature-dir", FEATURE, *argv])


def _set_method(rag_feature, rid, method):
    path = rag_feature / "threat-model.yaml"
    model = yaml.safe_load(path.read_text(encoding="utf-8"))
    for r in model["requirements"]:
        if r["id"] == rid:
            r["method"] = method
    path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")


def _records(rag_feature):
    return sorted((rag_feature / "security" / "records").glob("*.json"))


def test_record_stores_the_outcome_and_scan_lists_it(engine, rag_repo, rag_feature, capsys):
    code = _cli(engine, rag_repo, "record", "--requirement", "SR-002", "--", sys.executable, "-c", "print('limit ok')")
    assert code == 0
    (rec_path,) = _records(rag_feature)
    rec = json.loads(rec_path.read_text())
    assert rec["requirement"] == "SR-002" and rec["passed"] is True and rec["exit_code"] == 0
    assert rec["stdout"].strip() == "limit ok" and rec["kind"] == "command"
    scan = engine.converge_scan(engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo))
    (sr2,) = [r for r in scan["requirements"] if r["id"] == "SR-002"]
    assert sr2["records"][0]["path"].endswith(rec_path.name) and sr2["records"][0]["passed"] is True


def test_failing_command_is_recorded_as_failed(engine, rag_repo, rag_feature):
    assert _cli(engine, rag_repo, "record", "--requirement", "SR-002", "--no-output", "--",
                sys.executable, "-c", "import sys; sys.exit(3)") == 1
    rec = json.loads(_records(rag_feature)[0].read_text())
    assert rec["passed"] is False and rec["exit_code"] == 3 and "stdout" not in rec


def test_unknown_requirement_is_refused(engine, rag_repo):
    with pytest.raises(SystemExit, match="SR-099 is not a requirement"):
        _cli(engine, rag_repo, "record", "--requirement", "SR-099", "--", sys.executable, "-c", "pass")


def test_cargo_mutants_adapter_reads_outcomes(engine, rag_repo, rag_feature):
    out = rag_repo / "mutants.out"
    out.mkdir()
    (out / "outcomes.json").write_text(json.dumps({
        "total_mutants": 3, "caught": 1, "missed": 1, "timeout": 0, "unviable": 1,
        "outcomes": [
            {"scenario": "Baseline", "summary": "Success"},
            {"scenario": {"Mutant": {"file": "src/mac.rs", "function": {"function_name": "verify"},
                                     "span": {"start": {"line": 42, "column": 5}}, "replacement": "true"}},
             "summary": "MissedMutant"},
            {"scenario": {"Mutant": {"file": "src/mac.rs", "span": {"start": {"line": 7}}}}, "summary": "CaughtMutant"},
        ]}), encoding="utf-8")
    # a stand-in for `cargo mutants` (exit 2: some mutants missed)
    script = rag_repo / "cargo-mutants"
    script.write_text("import sys; sys.exit(2)\n")
    assert _cli(engine, rag_repo, "record", "--requirement", "SR-001", "--adapter", "cargo-mutants", "--",
                sys.executable, str(script)) == 1
    rec = json.loads(_records(rag_feature)[0].read_text())
    assert rec["adapter"] == "cargo-mutants" and rec["passed"] is False
    assert rec["summary"]["missed"] == 1 and rec["summary"]["missed_mutants"] == ["src/mac.rs:42 verify → true"]


def test_cargo_deny_adapter_collects_advisories(engine, rag_repo, rag_feature):
    lines = [
        {"type": "diagnostic", "fields": {"severity": "error", "code": "vulnerability", "message": "x",
                                          "advisory": {"id": "RUSTSEC-2024-0001"}}},
        {"type": "diagnostic", "fields": {"severity": "error", "code": "yanked", "message": "y"}},
        {"type": "summary", "fields": {"advisories": {"errors": 2, "warnings": 0}}},
    ]
    code = "import sys\n" + "".join(f"sys.stderr.write({json.dumps(json.dumps(l))} + '\\n')\n" for l in lines) + "sys.exit(1)\n"
    script = rag_repo / "fake_deny.py"
    script.write_text(code)
    assert _cli(engine, rag_repo, "record", "--requirement", "SR-002", "--adapter", "cargo-deny", "--",
                sys.executable, str(script)) == 1
    s = json.loads(_records(rag_feature)[0].read_text())["summary"]
    assert s["advisories"] == ["RUSTSEC-2024-0001"] and s["failed_checks"] == ["advisories"]
    assert s["codes"] == {"vulnerability": 1, "yanked": 1}


def test_ci_requirement_is_verified_only_by_a_passing_ci_record(engine, rag_repo, rag_feature):
    _set_method(rag_feature, "SR-002", "ci")
    paths, cfg = engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo)
    vf = rag_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(exist_ok=True)

    def verdict(evidence):
        vf.write_text(yaml.safe_dump({"verdicts": [{"requirement": "SR-002", "verdict": "verified", "method": "ci",
                                                    "evidence": evidence}]}))
        return engine.converge_apply(paths, cfg, vf, commit="c1", only=["SR-002"])

    with pytest.raises(SystemExit, match="not a record file under specs/007-rag-assistant/security/records/"):
        verdict("tests/agent/test_prompt_injection.py")
    with pytest.raises(SystemExit, match="--result pass"):
        _cli(engine, rag_repo, "record", "--requirement", "SR-002", "--ci-url", "https://ci.example/run/1")
    assert _cli(engine, rag_repo, "record", "--requirement", "SR-002", "--ci-url", "https://ci.example/run/1",
                "--result", "pass") == 0
    rec = _records(rag_feature)[0]
    summary = verdict(rec.relative_to(rag_repo).as_posix())
    assert "SR-002" in summary["requirements"]["verified"]


def test_remediation_task_for_ci_and_scan_asks_for_a_record(engine, rag_repo, rag_feature):
    _set_method(rag_feature, "SR-002", "ci")
    _set_method(rag_feature, "SR-003", "scan")
    paths, cfg = engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo)
    vf = rag_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(exist_ok=True)
    vf.write_text(yaml.safe_dump({"verdicts": [
        {"requirement": r, "verdict": "implemented-unverified", "evidence": "src/x.py:1"} for r in ("SR-002", "SR-003")]}))
    engine.converge_apply(paths, cfg, vf, commit="c1", only=["SR-002", "SR-003"])
    tasks = (rag_feature / "tasks.md").read_text(encoding="utf-8")
    assert "Run the CI check locally and record it for SR-002" in tasks and "pending-ci" in tasks
    assert "--ci-url <run-url> --result pass" in tasks
    assert "Run the check and record it for SR-003" in tasks and "Add a test for SR-002" not in tasks


@pytest.mark.parametrize("where", ["tests/records/x.json", "specs/008-other/security/records/SR-002-1.json", "../records/y.json"])
def test_a_record_outside_this_features_records_dir_never_verifies(engine, rag_repo, rag_feature, where):
    _set_method(rag_feature, "SR-002", "scan")
    forged = (rag_repo / where).resolve()
    forged.parent.mkdir(parents=True, exist_ok=True)
    forged.write_text(json.dumps({"requirement": "SR-002", "passed": True, "kind": "command"}))
    vf = rag_feature / "security" / "verdicts.yaml"
    vf.parent.mkdir(exist_ok=True)
    vf.write_text(yaml.safe_dump({"verdicts": [{"requirement": "SR-002", "verdict": "verified", "method": "scan",
                                                "evidence": where}]}))
    with pytest.raises(SystemExit, match="not a record file under"):
        engine.converge_apply(engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo), vf, commit="c1",
                              only=["SR-002"])


def test_a_local_command_does_not_prove_a_ci_requirement(engine, rag_repo, rag_feature):
    _set_method(rag_feature, "SR-002", "ci")
    assert _cli(engine, rag_repo, "record", "--requirement", "SR-002", "--ci-url", "https://ci/1", "--",
                sys.executable, "-c", "pass") == 0
    rec = _records(rag_feature)[0].relative_to(rag_repo).as_posix()
    vf = rag_feature / "security" / "verdicts.yaml"
    vf.write_text(yaml.safe_dump({"verdicts": [{"requirement": "SR-002", "verdict": "verified", "method": "ci",
                                                "evidence": rec}]}))
    with pytest.raises(SystemExit, match=r"command record \(kind: command\); method: ci needs a CI record.*pending-ci"):
        engine.converge_apply(engine.Paths(rag_repo, rag_feature), engine.load_config(rag_repo), vf, commit="c1",
                              only=["SR-002"])


def test_timeout_with_output_is_recorded_as_failed(engine, rag_repo, rag_feature):
    code = "import sys,time; print('started'); sys.stdout.flush(); sys.stderr.write('x'); sys.stderr.flush(); time.sleep(5)"
    assert _cli(engine, rag_repo, "record", "--requirement", "SR-002", "--timeout", "1", "--",
                sys.executable, "-c", code) == 1
    rec = json.loads(_records(rag_feature)[0].read_text())
    assert rec["exit_code"] == 124 and "timed out" in rec["stderr"] and rec["passed"] is False


@pytest.mark.parametrize("stale", [False, True])
def test_cargo_mutants_without_fresh_outcomes_fails_closed(engine, rag_repo, rag_feature, stale):
    if stale:
        out = rag_repo / "mutants.out"
        out.mkdir()
        (out / "outcomes.json").write_text(json.dumps({"caught": 1, "missed": 0, "outcomes": []}))
        import os
        os.utime(out / "outcomes.json", (1_000_000, 1_000_000))
    assert _cli(engine, rag_repo, "record", "--requirement", "SR-001", "--adapter", "cargo-mutants", "--",
                sys.executable, "-c", "pass") == 1
    rec = json.loads(_records(rag_feature)[0].read_text())
    assert rec["passed"] is False and "error" in rec["summary"]
