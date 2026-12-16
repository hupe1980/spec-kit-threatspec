import json
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
COMMAND_RE = re.compile(r"^speckit\.[a-z0-9-]+\.[a-z0-9-]+$")


def load_manifest():
    return yaml.safe_load((ROOT / "extension.yml").read_text(encoding="utf-8"))


def test_manifest_core_fields():
    m = load_manifest()
    assert m["schema_version"] == "1.0"
    ext = m["extension"]
    assert re.match(r"^[a-z0-9-]+$", ext["id"])
    assert re.match(r"^\d+\.\d+\.\d+$", ext["version"])
    for key in ("name", "description", "author", "repository", "license"):
        assert ext[key]
    assert len(ext["description"]) < 200
    assert re.match(r"^(>=|==|<=|>|<)\d", m["requires"]["speckit_version"])


def test_commands_are_namespaced_and_files_exist():
    m = load_manifest()
    ext_id = m["extension"]["id"]
    for cmd in m["provides"]["commands"]:
        assert COMMAND_RE.match(cmd["name"]), cmd["name"]
        assert cmd["name"].split(".")[1] == ext_id
        path = ROOT / cmd["file"]
        assert path.exists(), path
        text = path.read_text(encoding="utf-8")
        assert text.startswith("---\ndescription:"), "command needs frontmatter with description"
        assert "$ARGUMENTS" in text
        # Sibling references must use agent-neutral tokens, never literal slash commands
        for literal in ("/speckit.threatspec.", "/speckit-threatspec-"):
            assert literal not in text, f"{cmd['file']} hard-codes a slash invocation"


def test_templates_scripts_config_exist():
    m = load_manifest()
    for section in ("templates", "scripts"):
        for entry in m["provides"][section]:
            assert re.match(r"^[a-z0-9-]+$", entry["name"])
            assert "strategy" not in entry, "extensions may not declare a strategy"
            assert (ROOT / entry["file"]).exists(), entry["file"]
    for cfg in m["provides"]["config"]:
        assert (ROOT / cfg["template"]).exists()


def test_hooks_reference_provided_commands():
    m = load_manifest()
    provided = {c["name"] for c in m["provides"]["commands"]}
    for event, hook in m["hooks"].items():
        entries = hook if isinstance(hook, list) else [hook]
        for h in entries:
            assert h["command"] in provided, f"{event} references unknown command {h['command']}"
            assert h.get("optional") is True, f"{event} must default to optional"
            assert h.get("prompt")


def test_defaults_live_under_config():
    m = load_manifest()
    assert "defaults" not in m, "the CLI reads config.defaults, not a top-level defaults key"
    assert m["config"]["defaults"]["profiles"]


def test_config_template_scaffolds_the_default_profiles():
    tpl = yaml.safe_load((ROOT / "config-template.yml").read_text(encoding="utf-8"))
    assert tpl["profiles"] == load_manifest()["config"]["defaults"]["profiles"] == ["stride"]


def test_manifest_validates_with_specify_cli_if_installed():
    try:
        from specify_cli.extensions import ExtensionManifest  # type: ignore
    except Exception:  # pragma: no cover
        import pytest
        pytest.skip("specify_cli not importable in this interpreter")
    manifest = ExtensionManifest(ROOT / "extension.yml")
    assert manifest.id == "threatspec"
    assert len(manifest.commands) == 3


def test_description_and_tags_meet_publishing_guide():
    m = load_manifest()
    assert len(m["extension"]["description"]) < 100, "publishing guide: description under 100 characters"
    assert 2 <= len(m["tags"]) <= 5, "publishing guide: 2–5 tags"
    assert all(t == t.lower() and re.match(r"^[a-z0-9-]+$", t) for t in m["tags"])


def test_catalog_json_agrees_with_manifest():
    import json
    m = load_manifest()
    cat = json.loads((ROOT / "catalog.json").read_text(encoding="utf-8"))
    entry = cat["extensions"]["threatspec"]
    assert entry["version"] == m["extension"]["version"]
    assert entry["download_url"].endswith(f"/v{m['extension']['version']}.zip"), "download_url must be tag-pinned to the manifest version"
    assert entry["description"] == m["extension"]["description"]
    assert entry["tags"] == m["tags"]
    assert entry["provides"]["commands"] == len(m["provides"]["commands"])
    hooks = sum(len(h) if isinstance(h, list) else 1 for h in m["hooks"].values())
    assert entry["provides"]["hooks"] == hooks
    assert entry["requires"]["speckit_version"] == m["requires"]["speckit_version"]
    assert entry["license"] == m["extension"]["license"] and entry["repository"] == m["extension"]["repository"]


def test_extensionignore_keeps_repository_metadata_out_of_installs():
    """`specify extension add --dev` copies everything .extensionignore does not name; it has no built-in excludes."""
    patterns = {line.strip().rstrip("/") for line in (ROOT / ".extensionignore").read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.startswith("#")}
    for required in (".git", ".venv", ".github", "tests", "__pycache__"):
        assert required in patterns, f".extensionignore must exclude {required}"
    shipped = {"commands", "profiles", "schemas", "scripts", "templates", "extension.yml", "config-template.yml",
               "README.md", "LICENSE", "CHANGELOG.md"}
    assert not (patterns & shipped), "a shipped path is ignored"


def test_command_prompts_expand_user_input_once():
    """Agents substitute $ARGUMENTS textually; every extra occurrence repeats the whole user input."""
    for cmd in (ROOT / "commands").glob("*.md"):
        assert cmd.read_text(encoding="utf-8").count("$ARGUMENTS") == 1, cmd.name


def test_every_version_pin_matches_the_manifest():
    version = load_manifest()["extension"]["version"]
    assert f'VERSION = "{version}"' in (ROOT / "scripts" / "python" / "threatspec.py").read_text(encoding="utf-8")
    for f in ("preset/threatspec-sdd/preset.yml", "workflow/secure-sdd/workflow.yml"):
        assert yaml.safe_load((ROOT / f).read_text(encoding="utf-8"))[f.split("/")[0]]["version"] == version, f
    assert f'version = "{version}"' in (ROOT / "site" / "config.toml").read_text(encoding="utf-8")
    for f in ("README.md", "site/content/_index.md", "site/content/docs/workflow.md"):
        for pin in re.findall(r"(?:/tags/v|spec-kit-threatspec@v)(\d+\.\d+\.\d+)", (ROOT / f).read_text(encoding="utf-8")):
            assert pin == version, f"{f} pins v{pin}"


# Spec Kit (1.4.5) composes an `append` layer with the layer's own description, so each preset command restates
# the core one. Update these when Spec Kit changes its core descriptions.
CORE_DESCRIPTIONS = {
    "speckit.tasks": "Generate an actionable, dependency-ordered tasks.md for the feature based on available design artifacts",
    "speckit.analyze": "Perform a non-destructive cross-artifact consistency and quality analysis across spec.md, plan.md, "
                       "and tasks.md after task generation",
    "speckit.converge": "Assess the current codebase against the feature's spec, plan, and tasks, then append any remaining "
                        "unbuilt work as new tasks to tasks.md so implement can complete it",
    "speckit.checklist": "Generate a custom checklist for the current feature based on user requirements",
}


def test_preset_commands_keep_the_core_description():
    preset = ROOT / "preset" / "threatspec-sdd"
    templates = yaml.safe_load((preset / "preset.yml").read_text(encoding="utf-8"))["provides"]["templates"]
    assert {t["name"] for t in templates} == set(CORE_DESCRIPTIONS)
    for t in templates:
        fm = (preset / t["file"]).read_text(encoding="utf-8").split("---")[1]
        desc = yaml.safe_load(fm)["description"]
        assert desc.startswith(CORE_DESCRIPTIONS[t["name"]]), t["file"]
        assert "SR-###" in desc, t["file"]


def test_community_catalog_update_touches_only_the_threatspec_entry(tmp_path):
    """The release workflow rewrites Spec Kit's community catalog entry; nothing else in that file may change."""
    import subprocess
    import sys
    upstream = tmp_path / "catalog.community.json"
    upstream.write_text(
        '{\n  "schema_version": "1.0",\n  "updated_at": "2026-01-01T00:00:00Z",\n  "extensions": {\n'
        '    "aaa": { "id": "aaa", "tools": [ { "name": "git", "required": true } ] },\n'
        '    "threatspec": {\n      "id": "threatspec",\n      "version": "0.1.0",\n      "verified": true,\n'
        '      "downloads": 42,\n      "created_at": "2026-09-23T00:00:00Z"\n    },\n'
        '    "zzz": { "id": "zzz", "name": "brace } in a \\"string\\"" }\n  }\n}\n', encoding="utf-8")
    sha = "a" * 64
    subprocess.run([sys.executable, str(ROOT / ".github" / "scripts" / "community_catalog.py"), "apply", str(upstream),
                    str(ROOT / "catalog.json"), "--sha256", sha], check=True, capture_output=True)
    text = upstream.read_text(encoding="utf-8")
    data = json.loads(text)
    entry = data["extensions"]["threatspec"]
    ours = json.loads((ROOT / "catalog.json").read_text(encoding="utf-8"))["extensions"]["threatspec"]
    assert entry["version"] == ours["version"] and entry["download_url"] == ours["download_url"]
    assert entry["sha256"] == sha and entry["requires"] == ours["requires"]
    assert entry["verified"] is True and entry["downloads"] == 42 and entry["created_at"] == "2026-09-23T00:00:00Z"
    assert '"aaa": { "id": "aaa", "tools": [ { "name": "git", "required": true } ] },' in text  # untouched
    assert data["extensions"]["zzz"]["name"] == 'brace } in a "string"'
    assert data["updated_at"] != "2026-01-01T00:00:00Z"
    assert not any(t["name"] == "jsonschema" for t in entry["requires"]["tools"])


def test_community_catalog_issue_body_fills_every_required_form_field():
    """Spec Kit takes catalog updates as Extension Submission issues; its workflow parses `### <label>` sections."""
    import subprocess
    import sys
    sha = "b" * 64
    out = subprocess.run([sys.executable, str(ROOT / ".github" / "scripts" / "community_catalog.py"), "issue-body",
                          str(ROOT / "catalog.json"), str(ROOT / "extension.yml"), "--sha256", sha],
                         check=True, capture_output=True, text=True).stdout
    sections = dict(re.findall(r"^### (.+?)\n\n(.*?)(?=\n\n### |\Z)", out, re.S | re.M))
    for label in ("Extension ID", "Extension Name", "Version", "Description", "Author", "Repository URL", "Download URL",
                  "License", "Required Spec Kit Version", "Number of Commands", "Tags", "Key Features",
                  "Testing Details", "Example Usage", "Proposed Catalog Entry", "SHA-256"):
        assert sections.get(label, "").strip(), label
    version = load_manifest()["extension"]["version"]
    assert sections["Version"] == version and sections["SHA-256"].strip() == sha
    entry = json.loads(sections["Proposed Catalog Entry"].strip().removeprefix("```json").removesuffix("```"))
    assert entry["threatspec"]["sha256"] == sha and entry["threatspec"]["version"] == version
    published = json.loads((ROOT / "catalog.json").read_text(encoding="utf-8"))["extensions"]["threatspec"]["created_at"]
    assert entry["threatspec"]["created_at"] == published  # an update never resets the first publication date
