#!/usr/bin/env python3
"""ThreatSpec engine — deterministic core for the Spec Kit ThreatSpec extension.

Subcommands
  paths           Resolve repo root, feature directory and artifact paths
  init            Create an empty threat-model.yaml for a feature
  validate        Validate a model against the ThreatSpec schema and reference rules
  merge           Merge an LLM-produced model into the existing one (stable ids, human fields kept);
                  --patch applies a partial document keyed by id instead of a complete one
  record          Run a command once (or record a CI run) as evidence: security/records/SR-###-<time>.json
  baseline        init: write the project baseline at model.baseline; promote: move feature entries into it
  fmt             Normalise an agent-written incoming, patch, or verdicts file before merge or converge-apply
  rehash          Re-record the spec.md/plan.md hashes after an edit that left the model valid
  config          check | show | restore: configuration problems, the effective configuration, the reinstall backup
  techniques      List profile surfaces, techniques, and mitigation patterns (md | json); needs no feature
  render          Render threat-model.md and the SR block inside spec.md
  check           Run gap checks C1–C16 (md | json | sarif), exit code reflects severity
  coverage        Technique × surface × threat/disposition and SR → threat/mitigation/task tables
  converge-scan   Collect per-requirement evidence facts for the converge command
  converge-apply  Record verdicts, write the convergence report, append remediation tasks

Only the standard library plus PyYAML are required. Schema validation is built in, so a model validates
the same on every machine.
"""
from __future__ import annotations

import argparse
import copy
import datetime as _dt
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

try:
    import yaml
except ImportError:  # pragma: no cover
    # 69 (EX_UNAVAILABLE), as the wrappers use it: distinct from check's 1/2 and converge's 1/3.
    sys.stderr.write("threatspec: missing dependencies: PyYAML is not installed for this Python "
                     "(python3 -m pip install 'pyyaml>=6,<7', or run through threatspec.sh, which can use uv)\n")
    sys.exit(69)

VERSION = "0.5.0"  # extension.version in extension.yml
EXT_ROOT = Path(__file__).resolve().parent.parent.parent
SCHEMA_PATH = EXT_ROOT / "schemas" / "threat-model.schema.json"
PROFILES_DIR = EXT_ROOT / "profiles"
TEMPLATES_DIR = EXT_ROOT / "templates"

MODEL_FILE = "threat-model.yaml"
RENDER_FILE = "threat-model.md"
SECURITY_DIR = "security"
INCOMING_FILE = "incoming-threat-model.yaml"
PATCH_FILE = "incoming-threat-model.patch.yaml"
BEGIN_MARK = "<!-- threatspec:begin -->"
END_MARK = "<!-- threatspec:end -->"

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
LEVELS_DEFAULT = {"low": 0, "medium": 34, "high": 67}
MATRIX_DEFAULT = {
    "high": {"high": "critical", "medium": "high", "low": "medium"},
    "medium": {"high": "high", "medium": "medium", "low": "low"},
    "low": {"high": "medium", "medium": "low", "low": "low"},
}

# A tasks.md checkbox line: `- [ ] T001 …`, also `- [x]`, `- [~]` (in progress, counts as open),
# bold ids (`**T001**`), and inserted ids with a letter suffix (`T006a`).
TASK_RE = re.compile(r"^\s*-\s*\[( |x|X|~)\]\s*\*{0,2}(T\d{3,}[a-z]?)\*{0,2}(?![\w*])(.*)$")
TASK_NUM_RE = re.compile(r"\bT(\d{3,})[a-z]?\b")
SR_RE = re.compile(r"\bSR-\d{3,}\b")
SR_TAG_RE = re.compile(r"\[((?:SR-\d{3,})(?:\s*,\s*SR-\d{3,})*)\]")  # [SR-001] or [SR-001, SR-002]; prose mentions do not count
ENTITY_RE = re.compile(r"^\s*-\s*\*\*([^*]+)\*\*\s*:", re.MULTILINE)

KEY_ORDER = {
    "root": ["otmVersion", "project", "threatspec", "representations", "trustZones", "assets", "components",
             "dataflows", "threats", "mitigations", "requirements", "verification", "decisions"],
    "generic": ["id", "name", "type", "description", "statement", "priority", "categories", "cwes", "risk",
                "parent", "source", "destination", "bidirectional", "tags", "assets", "threats", "mitigations",
                "acceptance", "tasks", "riskReduction", "requirement", "method", "evidence", "result", "verdict",
                "justification", "verified_at", "verified_by", "commit", "threat", "status", "owner", "rationale",
                "expires", "decided_at", "attributes"],
}


# --------------------------------------------------------------------------- utilities

def now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def today() -> _dt.date:
    return _dt.datetime.now(_dt.timezone.utc).date()


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def normalize_dates(obj: Any) -> Any:
    """YAML parses bare dates into date objects; the model contract is ISO strings."""
    if isinstance(obj, dict):
        return {k: normalize_dates(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [normalize_dates(i) for i in obj]
    if isinstance(obj, _dt.datetime):
        return obj.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    if isinstance(obj, _dt.date):
        return obj.isoformat()
    return obj


def load_yaml(path: Path) -> Any:
    try:
        with path.open("r", encoding="utf-8") as fh:
            return normalize_dates(yaml.safe_load(fh) or {})
    except yaml.YAMLError as exc:
        raise SystemExit(
            f"threatspec: YAML parse error in {path}: {exc}\n"
            "Hint: quote any scalar that contains ': ', '#', or starts with '[' — e.g. "
            "name: \"[NEEDS CLARIFICATION: auth method]\"") from None


def read_yaml(path: Path) -> Tuple[Any, Optional[str]]:
    """(document, None), or (None, first line of the parse error): for callers that report a bad file instead of
    stopping on it."""
    try:
        return load_yaml(path), None
    except SystemExit as exc:
        return None, str(exc).splitlines()[0]


def order_keys(obj: Any, order: List[str]) -> Any:
    if isinstance(obj, dict):
        known = [k for k in order if k in obj]
        rest = sorted(k for k in obj if k not in order)
        return {k: order_keys(obj[k], KEY_ORDER["generic"]) for k in known + rest}
    if isinstance(obj, list):
        return [order_keys(i, KEY_ORDER["generic"]) for i in obj]
    return obj


def sort_entities(model: Dict[str, Any]) -> Dict[str, Any]:
    for key in ("trustZones", "assets", "components", "dataflows", "threats", "mitigations", "requirements",
                "verification", "decisions"):
        items = model.get(key)
        if isinstance(items, list):
            model[key] = sorted(items, key=lambda i: str(i.get("id", "")))
    ts = model.get("threatspec") or {}
    if isinstance(ts.get("actors"), list):
        ts["actors"] = sorted(ts["actors"], key=lambda i: str(i.get("id", "")))
    if isinstance(ts.get("sources"), list):
        ts["sources"] = sorted(ts["sources"], key=lambda i: str(i.get("path", "") if isinstance(i, dict) else i))
    return model


def dump_yaml(model: Dict[str, Any]) -> str:
    ordered = order_keys(sort_entities(copy.deepcopy(model)), KEY_ORDER["root"])
    return yaml.safe_dump(ordered, sort_keys=False, allow_unicode=True, width=110, default_flow_style=False)


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def git(args: List[str], cwd: Path) -> Optional[str]:
    try:
        out = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=False)
        return out.stdout.strip() if out.returncode == 0 else None
    except OSError:
        return None


# Planning files: their drift is C9's business, and converge writes into them, so they never make a tree "modified".
PLANNING_PREFIXES = ("specs/", ".specify/")
MAX_LISTED_CHANGES = 50


def worktree_state(repo: Path) -> Dict[str, Any]:
    """HEAD and how the working tree differs from it. Tracked changes and non-ignored untracked files count: a
    Rust build compiles an untracked module and Cargo discovers an untracked integration test. Ignored files and
    planning files under specs/ and .specify/ do not. `digest` identifies the exact modified tree (paths and
    contents), so a later run can tell whether it judges the same code."""
    head = git(["rev-parse", "--short", "HEAD"], repo)
    # Porcelain paths are relative to the git top level; the project may be a subdirectory of it (a monorepo).
    prefix = git(["rev-parse", "--show-prefix"], repo) or ""
    try:
        out = subprocess.run(["git", "-C", str(repo), "status", "--porcelain=v1", "-z", "--untracked-files=all",
                              "--no-renames", "--", "."], capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        out = None
    if head is None or out is None or out.returncode != 0:
        return {"commit": head, "dirty": False, "changed": [], "digest": None, "git": head is not None}
    paths = (entry[3:] for entry in out.stdout.decode("utf-8", "surrogateescape").split("\0") if len(entry) > 3)
    paths = (p[len(prefix):] if prefix and p.startswith(prefix) else p for p in paths)
    changed = sorted({p for p in paths if not p.startswith(PLANNING_PREFIXES)})
    if not changed:
        return {"commit": head, "dirty": False, "changed": [], "digest": None, "git": True}
    h = hashlib.sha256()
    for rel in changed:
        f = repo / rel
        h.update(rel.encode("utf-8", "surrogateescape") + b"\0")
        h.update((sha256_file(f) if f.is_file() else "deleted").encode() + b"\n")
    return {"commit": head, "dirty": True, "changed": changed, "digest": "sha256:" + h.hexdigest(), "git": True}


def describe_worktree(state: Dict[str, Any]) -> str:
    """`54c4118` (clean) or `54c4118`, working tree modified (3 paths, sha256:abcd1234…)."""
    base = f"`{state.get('commit') or 'no commit'}`"
    if not state.get("dirty"):
        return base + (" (clean)" if state.get("commit") else "")
    n = state.get("count", len(state.get("changed") or []))
    return f"base {base}, working tree modified ({n} path{'s' if n != 1 else ''}, {str(state.get('digest'))[:19]}…)"


# --------------------------------------------------------------------------- paths & config

def find_repo_root(start: Path) -> Path:
    cur = start.resolve()
    for candidate in [cur, *cur.parents]:
        if (candidate / ".specify").is_dir() or (candidate / ".git").exists():
            return candidate
    return cur


FEATURE_SOURCE = {"how": "none"}


def feature_paths(repo: Path) -> Dict[str, Path]:
    """Feature directory name → path. A directory under `specs/` with a spec.md or threat-model.yaml is a feature;
    one without (`specs/archive/`) is a group whose children are features. A top-level feature wins a name clash."""
    specs = repo / "specs"
    out: Dict[str, Path] = {}
    if not specs.is_dir():
        return out
    groups = []
    for d in sorted(specs.iterdir()):
        if not d.is_dir() or d.name.startswith("."):
            continue
        if (d / "spec.md").exists() or (d / MODEL_FILE).exists():
            out[d.name] = d
        else:
            groups.append(d)
    for g in groups:
        for d in sorted(g.iterdir()):
            if d.is_dir() and ((d / "spec.md").exists() or (d / MODEL_FILE).exists()):
                out.setdefault(d.name, d)
    return out


ARCHIVE_GROUPS = {"archive", "archived"}


def is_archived(repo: Path, feature: Path) -> bool:
    """A feature under specs/archive/ (or specs/archived/)."""
    try:
        parts = feature.resolve().relative_to((repo / "specs").resolve()).parts
    except ValueError:
        return False
    return len(parts) > 1 and parts[0].lower() in ARCHIVE_GROUPS


def _feature_at(repo: Path, value: str, origin: str) -> Path:
    p = Path(value)
    p = p if p.is_absolute() else repo / p
    if not p.is_dir():
        raise SystemExit(f"threatspec: {origin} names {value}, which does not exist; fix it or pass --feature-dir")
    return p


def resolve_feature_dir(repo: Path, explicit: Optional[str]) -> Optional[Path]:
    """Resolution order: --feature-dir, $SPECIFY_FEATURE_DIRECTORY, .specify/feature.json (Spec Kit's own order),
    then $SPECIFY_FEATURE, the git branch name, and the newest spec. A directory named by the first three must
    exist; the engine never falls back past it."""
    if explicit:
        FEATURE_SOURCE["how"] = "--feature-dir"
        return _feature_at(repo, explicit, "--feature-dir")
    env_dir = os.environ.get("SPECIFY_FEATURE_DIRECTORY")
    if env_dir:
        FEATURE_SOURCE["how"] = "SPECIFY_FEATURE_DIRECTORY"
        return _feature_at(repo, env_dir, "SPECIFY_FEATURE_DIRECTORY")
    fj = repo / ".specify" / "feature.json"
    if fj.exists():
        try:
            value = (json.loads(fj.read_text(encoding="utf-8")) or {}).get("feature_directory")
        except (ValueError, AttributeError) as exc:
            raise SystemExit(f"threatspec: {fj} is not valid JSON ({exc})") from None
        if value:
            FEATURE_SOURCE["how"] = "feature.json"
            return _feature_at(repo, str(value), ".specify/feature.json")
    known = feature_paths(repo)
    # Archived features are frozen: only an explicit name (above) selects one.
    known = {n: d for n, d in known.items() if not is_archived(repo, d)}
    env = os.environ.get("SPECIFY_FEATURE")
    if env and env in known:
        FEATURE_SOURCE["how"] = "SPECIFY_FEATURE"
        return known[env]
    branch = git(["rev-parse", "--abbrev-ref", "HEAD"], repo)
    if branch and branch in known:
        FEATURE_SOURCE["how"] = "git-branch"
        return known[branch]
    candidates = sorted((d for d in known.values() if (d / "spec.md").exists()),
                        key=lambda d: d.stat().st_mtime, reverse=True)
    if candidates:
        FEATURE_SOURCE["how"] = "newest-spec"
        return candidates[0]
    return None


def load_config(repo: Path, strict: bool = True) -> Dict[str, Any]:
    """Manifest defaults, then the configuration files, then SPECKIT_THREATSPEC_* variables. With strict=False an
    unparsable configuration file is skipped (paths and `config check` report it) instead of stopping the engine."""
    cfg: Dict[str, Any] = {}
    ext_manifest = EXT_ROOT / "extension.yml"
    if ext_manifest.exists():
        cfg = copy.deepcopy((load_yaml(ext_manifest).get("config") or {}).get("defaults") or {})
    ext_dir = repo / ".specify" / "extensions" / "threatspec"
    for name in ("threatspec-config.yml", "threatspec-config.local.yml"):
        p = ext_dir / name
        if p.exists():
            doc, err = (load_yaml(p), None) if strict else read_yaml(p)
            if isinstance(doc, dict):
                deep_update(cfg, doc)
    prefix = "SPECKIT_THREATSPEC_"
    for key, value in os.environ.items():
        if key.startswith(prefix):
            parts = key[len(prefix):].lower().split("_")
            if parts == ["enforcement"]:
                cfg["enforcement"] = value
            elif parts == ["profiles"]:
                cfg["profiles"] = [v.strip() for v in value.split(",") if v.strip()]
    return cfg


CONFIG_DIR = Path(".specify") / "extensions" / "threatspec"
CONFIG_FILES = ("threatspec-config.yml", "threatspec-config.local.yml")
# Spec Kit's `extension remove` keeps the configuration here; `add` then writes a fresh template.
CONFIG_BACKUP = Path(".specify") / "extensions" / ".backup" / "threatspec" / "threatspec-config.yml"
# Every configuration key: a tuple of allowed values, a type, or a nested mapping.
CONFIG_SCHEMA: Dict[str, Any] = {
    "profiles": list, "enforcement": ("warn", "strict"),
    "severity": {"block_on": list},
    "risk_acceptance": {"require_owner": bool, "max_duration_days": int},
    "model": {"baseline": (str, type(None)), "write_requirements_to_spec": bool, "render_markdown": bool,
              "diagram": ("mermaid", "none")},
    "verification": {"test_command": str, "evidence_markers": list, "test_dirs": list, "test_patterns": list},
}
REMOVED_CONFIG = {
    "severity.matrix": "0.4.0: the likelihood × impact matrix comes from the stride profile",
    "verification.scanners": "0.5.0: record a scanner run with `threatspec.sh record --requirement SR-### -- <command>`",
}


def config_key_problems(doc: Any, where: str) -> List[Tuple[str, str, str]]:
    """(dotted key, summary, recommendation) for unknown, removed, and mistyped keys of one configuration file."""
    out: List[Tuple[str, str, str]] = []
    if doc is None:
        return out
    if not isinstance(doc, dict):
        return [("<root>", f"{where} is not a mapping", "Rewrite it from config-template.yml")]

    def walk(node: Dict[str, Any], schema: Dict[str, Any], prefix: str) -> None:
        for key, value in node.items():
            dotted = f"{prefix}{key}"
            if dotted in REMOVED_CONFIG:
                out.append((dotted, f"`{dotted}` in {where} was removed in {REMOVED_CONFIG[dotted]}; it has no effect",
                            f"Delete `{dotted}`"))
                continue
            if key not in schema:
                known = ", ".join(sorted(schema))
                out.append((dotted, f"Unknown key `{dotted}` in {where}; it has no effect",
                            f"Delete it or fix the spelling ({'known keys here: ' + known if known else ''})"))
                continue
            rule = schema[key]
            if isinstance(rule, dict):
                if isinstance(value, dict):
                    walk(value, rule, dotted + ".")
                elif value is not None:
                    out.append((dotted, f"`{dotted}` in {where} must be a mapping", f"Write `{dotted}:` with sub-keys"))
            elif isinstance(rule, tuple) and all(isinstance(x, str) for x in rule):
                if value not in rule:
                    out.append((dotted, f"`{dotted}: {value}` in {where} is not one of {', '.join(rule)}",
                                f"Use one of {', '.join(rule)}"))
            else:
                types = rule if isinstance(rule, tuple) else (rule,)
                ok = isinstance(value, types) and not (bool not in types and isinstance(value, bool))
                if not ok:
                    names = " or ".join("null" if t is type(None) else t.__name__ for t in types)
                    out.append((dotted, f"`{dotted}` in {where} must be {names}, not {type(value).__name__}",
                                f"Fix the value of `{dotted}`"))
    walk(doc, CONFIG_SCHEMA, "")
    return out


def config_problems(repo: Path, cfg: Dict[str, Any], model: Optional[Dict[str, Any]] = None) -> List[Tuple[str, str, str, str]]:
    """(severity, location, summary, recommendation): configuration that is silently ignored or that contradicts the
    repository. Read by `check` (C16), `paths`, and `config check`."""
    out: List[Tuple[str, str, str, str]] = []
    for name in CONFIG_FILES:
        f = repo / CONFIG_DIR / name
        if not f.exists():
            continue
        rel = (CONFIG_DIR / name).as_posix()
        doc, err = read_yaml(f)
        if err:
            out.append(("high", rel, f"{rel} is not valid YAML; the engine stops on it ({err})", "Fix the YAML syntax"))
            continue
        out += [("low", rel, summary, rec) for _, summary, rec in config_key_problems(doc, rel)]
    cfg_rel = (CONFIG_DIR / CONFIG_FILES[0]).as_posix()
    known = {f.stem for f in PROFILES_DIR.glob("*.yaml")}
    profiles = cfg.get("profiles")
    for prof in profiles if isinstance(profiles, list) else []:
        if prof not in known:
            out.append(("medium", cfg_rel, f"Profile `{prof}` does not exist; its techniques are not applied",
                        f"Use one of {', '.join(sorted(known))}"))
    base = (cfg.get("model") or {}).get("baseline")
    if isinstance(base, str) and base and not (repo / base).exists() and not ((model or {}).get("threatspec") or {}).get("extends"):
        out.append(("low", cfg_rel, f"model.baseline names {base}, which does not exist; feature models get "
                                    "`extends: null` and inherit nothing",
                    "Run `threatspec.sh baseline init --link` to create it, or set `model.baseline: null`"))
    markers = (cfg.get("verification") or {}).get("evidence_markers")
    if isinstance(markers, list) and markers and specs_ignored(repo):
        out.append(("low", cfg_rel, "verification.evidence_markers asks tests to carry planning ids, but git ignores "
                                    "specs/, so the ids would point at files nobody else has",
                    "Remove evidence_markers (unset means none while specs/ is ignored) or set it to []"))
    backup, live = repo / CONFIG_BACKUP, repo / CONFIG_DIR / CONFIG_FILES[0]
    template = EXT_ROOT / "config-template.yml"
    if backup.exists() and live.exists() and template.exists() and same_text(live, template):
        (old_doc, err), (new_doc, _) = read_yaml(backup), read_yaml(live)
        if err:
            out.append(("low", CONFIG_BACKUP.as_posix(), f"The configuration backup is not valid YAML ({err})",
                        "Fix or delete it; `config restore` cannot use it"))
        old, new = flatten_config(old_doc or {}), flatten_config(new_doc or {})
        differ = sorted(k for k in set(old) | set(new) if old.get(k) != new.get(k)) if not err else []
        if differ:
            out.append(("medium", cfg_rel, "threatspec-config.yml is the fresh template a reinstall wrote; your previous "
                                           f"configuration in {CONFIG_BACKUP.as_posix()} differs in "
                                           + ", ".join(f"`{k}`" for k in differ),
                        "Run `threatspec.sh config restore` to bring it back (removed keys are reported afterwards)"))
    return out


def same_text(a: Path, b: Path) -> bool:
    """Equal content regardless of line endings (a Windows checkout or copy may turn LF into CRLF)."""
    try:
        return a.read_bytes().replace(b"\r\n", b"\n") == b.read_bytes().replace(b"\r\n", b"\n")
    except OSError:
        return False


def flatten_config(doc: Any, prefix: str = "") -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    if isinstance(doc, dict):
        for k, v in doc.items():
            if isinstance(v, dict):
                out.update(flatten_config(v, f"{prefix}{k}."))
            else:
                out[f"{prefix}{k}"] = v
    return out


def deep_update(base: Dict[str, Any], incoming: Dict[str, Any]) -> Dict[str, Any]:
    for k, v in incoming.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            deep_update(base[k], v)
        else:
            base[k] = v
    return base


def load_profiles(names: Iterable[str]) -> List[Dict[str, Any]]:
    out = []
    for n in names:
        p = PROFILES_DIR / f"{n}.yaml"
        if p.exists():
            out.append(load_yaml(p))
    return out


def model_profiles(model: Dict[str, Any], cfg: Dict[str, Any]) -> List[str]:
    return list((model.get("threatspec") or {}).get("profiles") or cfg.get("profiles") or ["stride"])


def severity_matrix(profiles: List[Dict[str, Any]]) -> Tuple[Dict[str, int], Dict[str, Dict[str, str]]]:
    for prof in profiles:
        sm = prof.get("severity_matrix")
        if sm:
            return sm.get("levels", LEVELS_DEFAULT), sm.get("matrix", MATRIX_DEFAULT)
    return LEVELS_DEFAULT, MATRIX_DEFAULT


def level_of(value: int, levels: Dict[str, int]) -> str:
    lvl = "low"
    for name in ("low", "medium", "high"):
        if value >= levels.get(name, LEVELS_DEFAULT[name]):
            lvl = name
    return lvl


def is_clarification(threat: Dict[str, Any]) -> bool:
    return (threat.get("attributes") or {}).get("disposition") == "needs-clarification"


def effective_severity(threat: Dict[str, Any], levels: Dict[str, int], matrix: Dict[str, Dict[str, str]]) -> str:
    at = threat.get("attributes") or {}
    if is_clarification(threat):
        return "unrated"
    return (at.get("severity_override") or {}).get("level") or at.get("severity") or compute_severity(threat, levels, matrix)


def compute_severity(threat: Dict[str, Any], levels: Dict[str, int], matrix: Dict[str, Dict[str, str]]) -> str:
    risk = threat.get("risk") or {}
    lk = level_of(int(risk.get("likelihood", 0)), levels)
    im = level_of(int(risk.get("impact", 0)), levels)
    return matrix.get(lk, {}).get(im, "low")


class Paths:
    def __init__(self, repo: Path, feature: Optional[Path]):
        self.repo = repo
        self.feature = feature
        self.spec = feature / "spec.md" if feature else None
        self.plan = feature / "plan.md" if feature else None
        self.tasks = feature / "tasks.md" if feature else None
        self.model = feature / MODEL_FILE if feature else None
        self.render = feature / RENDER_FILE if feature else None
        self.security = feature / SECURITY_DIR if feature else None
        self.constitution = repo / ".specify" / "memory" / "constitution.md"

    def as_dict(self) -> Dict[str, Any]:
        def s(p: Optional[Path]) -> Optional[str]:
            return str(p) if p else None
        return {
            "REPO_ROOT": str(self.repo),
            "FEATURE_DIR": s(self.feature),
            "SPEC": s(self.spec), "PLAN": s(self.plan), "TASKS": s(self.tasks),
            "MODEL": s(self.model), "RENDER": s(self.render), "SECURITY_DIR": s(self.security),
            "CONSTITUTION": s(self.constitution),
            "EXISTS": {k: bool(p and p.exists()) for k, p in
                       (("spec", self.spec), ("plan", self.plan), ("tasks", self.tasks), ("model", self.model),
                        ("constitution", self.constitution))},
            "FEATURE_SOURCE": FEATURE_SOURCE["how"],
            "EXTENSION_ROOT": str(EXT_ROOT),
        }


def get_paths(args: argparse.Namespace) -> Paths:
    explicit_repo = getattr(args, "repo", None)
    repo = Path(explicit_repo).resolve() if explicit_repo else find_repo_root(Path.cwd())
    feature = resolve_feature_dir(repo, getattr(args, "feature_dir", None))
    if feature is not None:
        print(f"feature: {feature_label(repo, feature)} (from {FEATURE_SOURCE['how']})", file=sys.stderr)
    return Paths(repo, feature)


def feature_label(repo: Path, feature: Path) -> str:
    try:
        return feature.resolve().relative_to(repo.resolve()).as_posix()
    except ValueError:
        return str(feature)


# --------------------------------------------------------------------------- model helpers

def empty_model(project_id: str, name: str, profiles: List[str], baseline: Optional[str]) -> Dict[str, Any]:
    return {
        "otmVersion": "0.2.0",
        "project": {"id": project_id, "name": name},
        "threatspec": {
            "version": "0.1",
            "generated": now_iso(),
            "profiles": list(profiles),
            "extends": baseline,
            "sources": [],
            "actors": [],
            "surfaces": [],
            "dispositions": [],
        },
        "trustZones": [], "assets": [], "components": [], "dataflows": [],
        "threats": [], "mitigations": [], "requirements": [], "verification": [], "decisions": [],
    }


def load_model(path: Path) -> Dict[str, Any]:
    model = load_yaml(path)
    if not isinstance(model, dict):
        raise SystemExit(f"threatspec: {path} is not a mapping")
    return model


def baseline_path(model: Dict[str, Any], model_path: Path) -> Optional[Path]:
    """Where `threatspec.extends` points: relative to the model (what init writes), else to the repository root."""
    ext = (model.get("threatspec") or {}).get("extends")
    if not ext:
        return None
    p = Path(str(ext))
    if p.is_absolute():
        return p
    near = (model_path.parent / p).resolve()
    if near.exists():
        return near
    return (find_repo_root(model_path.parent) / p).resolve()


def _inside_repo(p: Path, model_path: Path) -> bool:
    return p.resolve().is_relative_to(find_repo_root(model_path.parent).resolve())


def load_baseline(model: Dict[str, Any], model_path: Path) -> Optional[Dict[str, Any]]:
    p = baseline_path(model, model_path)
    if not p or not p.exists() or not _inside_repo(p, model_path):
        return None
    data = load_yaml(p)
    return data if isinstance(data, dict) else None


def baseline_missing(model: Dict[str, Any], model_path: Path) -> List[str]:
    p = baseline_path(model, model_path)
    if p and not _inside_repo(p, model_path):
        return [f"threatspec.extends names {model['threatspec']['extends']}, which is outside the repository; "
                "a baseline must live in the project"]
    if p and not p.exists():
        return [f"threatspec.extends names {model['threatspec']['extends']}, which does not exist "
                "(create it with `baseline init`, or set extends: null)"]
    return []


def merged_view(model: Dict[str, Any], baseline: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Union of baseline and feature model for reference resolution; the feature wins on id clash."""
    if not baseline:
        return model
    view = copy.deepcopy(model)
    for key in ("trustZones", "assets", "components", "dataflows", "threats", "mitigations", "requirements",
                "verification", "decisions"):
        ids = {i.get("id") for i in view.get(key) or []}
        for item in baseline.get(key) or []:
            if item.get("id") not in ids:
                view.setdefault(key, []).append(item)
    bts = baseline.get("threatspec") or {}
    vts = view.setdefault("threatspec", {})
    ids = {a.get("id") for a in vts.get("actors") or []}
    for a in bts.get("actors") or []:
        if a.get("id") not in ids:
            vts.setdefault("actors", []).append(a)
    # Inherited dispositions are judged against the feature's own surfaces (C11); the feature's wins.
    techs = {d.get("technique") for d in vts.get("dispositions") or []}
    for d in bts.get("dispositions") or []:
        if isinstance(d, dict) and d.get("technique") not in techs:
            vts.setdefault("dispositions", []).append({**d, "inherited": True})
    return view


def baseline_conflicts(model: Dict[str, Any], baseline: Optional[Dict[str, Any]]) -> List[str]:
    """Feature requirements that reuse a baseline SR id. SR ids are unique across the project: a clash would
    silently replace the baseline requirement in the merged view and re-point the baseline's references."""
    if not baseline:
        return []
    base_ids = set(index_by_id(baseline.get("requirements")))
    clashes = sorted(set(index_by_id(model.get("requirements"))) & base_ids)
    if not clashes:
        return []
    highest = max((int(m.group(1)) for i in base_ids if (m := re.match(r"SR-(\d+)$", str(i)))), default=0)
    return [f"requirements[{rid}] redefines baseline requirement {rid}; feature SR ids continue after the "
            f"baseline's highest (SR-{highest:03d})" for rid in clashes]


def index_by_id(items: Optional[List[Dict[str, Any]]]) -> Dict[str, Dict[str, Any]]:
    return {i["id"]: i for i in (items or []) if isinstance(i, dict) and "id" in i}


def strip_managed_block(text: str) -> str:
    """Remove the ThreatSpec-managed SR block (and the blank lines it brought) so our own render never counts as drift."""
    pattern = re.escape(BEGIN_MARK) + r".*?" + re.escape(END_MARK) + r"\n*"
    return re.sub(pattern, "", text, flags=re.S)


def source_hash(path: Path) -> str:
    """Content hash used for drift detection, stable across platforms.

    Text is read with universal newlines (so CRLF checkouts hash like LF ones), the ThreatSpec-managed
    block is removed from spec.md, and trailing newlines are trimmed.
    """
    text = path.read_text(encoding="utf-8")  # universal newline mode normalises \r\n to \n
    if path.name == "spec.md":
        text = strip_managed_block(text)
    return hashlib.sha256(text.rstrip("\n").encode("utf-8")).hexdigest()


def recorded_sources(model: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Recorded `threatspec.sources` by path. Malformed entries are skipped: C1 reports them."""
    return {s["path"]: s for s in (model.get("threatspec") or {}).get("sources") or []
            if isinstance(s, dict) and s.get("path")}


HEADING_RE = re.compile(r"^(#{1,3})\s+(.+?)\s*#*\s*$")
# Spec sections whose edits change wording, not what is modelled: drift there is a rehash candidate.
WORDING_SECTION_RE = re.compile(r"requirement|scenario|stor(?:y|ies)|acceptance|success|criteria|edge case|"
                                r"clarification|assumption|overview|summary|testing|notes", re.I)


def section_hashes(path: Path) -> Dict[str, str]:
    """Short hash per heading (levels 1–3, outside code fences), keyed `Parent › Child`; text before the first
    heading is `(top)`. Same normalisation as `source_hash`."""
    text = path.read_text(encoding="utf-8")
    if path.name == "spec.md":
        text = strip_managed_block(text)
    sections: Dict[str, List[str]] = {"(top)": []}
    trail: List[str] = []
    current, fence = "(top)", False
    for line in text.splitlines():
        if line.lstrip().startswith(("```", "~~~")):
            fence = not fence
        m = None if fence else HEADING_RE.match(line)
        if m:
            level = len(m.group(1))
            trail = trail[:level - 1] + [re.sub(r"\s*\*\([^)]*\)\*$", "", m.group(2))]  # Spec Kit's *(mandatory)*
            name = " › ".join(t for t in trail[1:] or trail)  # the document title is not part of the path
            current = name
            n = 2
            while current in sections:
                current = f"{name} ({n})"
                n += 1
            sections[current] = []
        else:
            sections[current].append(line)
    return {k: hashlib.sha256("\n".join(v).strip().encode("utf-8")).hexdigest()[:16]
            for k, v in sections.items() if k != "(top)" or "".join(v).strip()}


def sources_for(paths: Paths) -> List[Dict[str, Any]]:
    out = []
    for p in (paths.spec, paths.plan):
        if p and p.exists():
            out.append({"path": p.name, "sha256": source_hash(p), "sections": section_hashes(p)})
    return out


def section_changes(recorded: Dict[str, Any], current: Dict[str, Any]) -> Optional[List[str]]:
    """Changed, added (+), and removed (−) section names, or None when the record predates section hashes."""
    old, new = recorded.get("sections"), current.get("sections") or {}
    if not isinstance(old, dict):
        return None
    return ([k for k in new if k in old and new[k] != old[k]] + [f"+{k}" for k in new if k not in old]
            + [f"−{k}" for k in old if k not in new])


def drift_advice(path: str, changes: Optional[List[str]], feature_dir: str) -> str:
    rehash = f"`threatspec.sh rehash --feature-dir {feature_dir}`"
    if changes is None:
        return ("Re-run the model command; if you reviewed the edit and it changes no asset, flow, surface, or trust "
                f"boundary, run {rehash} (it also starts tracking sections)")
    if path == "spec.md" and changes and all(WORDING_SECTION_RE.search(c.lstrip("+−")) and "entit" not in c.lower()
                                            for c in changes):
        return (f"Only wording sections changed: if the edit adds no entity, flow, surface, or trust boundary, run {rehash}; "
                "otherwise re-run the model command")
    return ("Re-run the model command" + (" with --from-plan" if path == "plan.md" else "")
            + f"; if you reviewed the edit and it changes nothing modelled, run {rehash}")


# --------------------------------------------------------------------------- validation

# The schema uses a small subset of JSON Schema 2020-12. The engine validates that subset itself, so the result
# never depends on which Python packages a machine has; tests pin the subset (SCHEMA_KEYWORDS) to the schema.
SCHEMA_KEYWORDS = {"$schema", "$id", "$defs", "$ref", "title", "description", "type", "properties", "required",
                   "additionalProperties", "items", "pattern", "enum", "minLength", "minimum", "maximum", "minItems"}
_JSON_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}
_SCHEMA_CACHE: Dict[str, Any] = {}


def load_schema() -> Dict[str, Any]:
    if "schema" not in _SCHEMA_CACHE:
        _SCHEMA_CACHE["schema"] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    return _SCHEMA_CACHE["schema"]


def _type_ok(value: Any, name: str) -> bool:
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    t = _JSON_TYPES.get(name)
    return t is not None and isinstance(value, t) and not (name != "boolean" and isinstance(value, bool))


def _validate_node(value: Any, node: Dict[str, Any], root: Dict[str, Any], path: List[str], errors: List[str]) -> None:
    loc = "/".join(path) or "<root>"
    if "$ref" in node:
        ref = node["$ref"]
        if not ref.startswith("#/"):
            raise ValueError(f"unsupported $ref {ref}")
        target: Any = root
        for part in ref[2:].split("/"):
            target = target[part]
        _validate_node(value, target, root, path, errors)
    if "type" in node:
        types = node["type"] if isinstance(node["type"], list) else [node["type"]]
        if not any(_type_ok(value, t) for t in types):
            errors.append(f"{loc}: {value!r} is not of type {' or '.join(repr(t) for t in types)}")
            return
    if "enum" in node and value not in node["enum"]:
        errors.append(f"{loc}: {value!r} is not one of {node['enum']}")
    if isinstance(value, str):
        if "minLength" in node and len(value) < node["minLength"]:
            errors.append(f"{loc}: {value!r} is shorter than {node['minLength']}")
        if "pattern" in node and not re.search(node["pattern"], value):
            errors.append(f"{loc}: {value!r} does not match {node['pattern']!r}")
    if _type_ok(value, "number"):
        if "minimum" in node and value < node["minimum"]:
            errors.append(f"{loc}: {value!r} is less than the minimum of {node['minimum']}")
        if "maximum" in node and value > node["maximum"]:
            errors.append(f"{loc}: {value!r} is greater than the maximum of {node['maximum']}")
    if isinstance(value, list):
        if "minItems" in node and len(value) < node["minItems"]:
            errors.append(f"{loc}: {value!r} should be non-empty" if node["minItems"] == 1
                          else f"{loc}: needs at least {node['minItems']} items")
        if "items" in node:
            for i, item in enumerate(value):
                _validate_node(item, node["items"], root, path + [str(i)], errors)
    if isinstance(value, dict):
        for key in node.get("required") or []:
            if key not in value:
                errors.append(f"{loc}: {key!r} is a required property")
        props = node.get("properties") or {}
        extra = node.get("additionalProperties", True)
        for key, item in value.items():
            if key in props:
                _validate_node(item, props[key], root, path + [str(key)], errors)
            elif extra is False:
                errors.append(f"{loc}: additional property {key!r} is not allowed")
            elif isinstance(extra, dict):
                _validate_node(item, extra, root, path + [str(key)], errors)


def schema_validate(model: Any) -> List[str]:
    """Validate against schemas/threat-model.schema.json with the engine's own validator (same result everywhere)."""
    schema = load_schema()
    errors: List[str] = []
    if not isinstance(model, dict):
        return ["<root>: the model is not a mapping"]
    _validate_node(model, schema, schema, [], errors)
    return errors


def _entity_fields(key: str) -> Tuple[Set[str], Set[str]]:
    """Top-level and `attributes` fields of an entity list, from the schema."""
    item = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))["properties"][key]["items"].get("properties") or {}
    return set(item) - {"attributes"}, set((item.get("attributes") or {}).get("properties") or {})


def _schema_keys() -> Dict[str, Tuple[Set[str], Set[str]]]:
    """Allowed top-level and `attributes` keys per entity list, read from the schema."""
    props = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))["properties"]
    out: Dict[str, Tuple[Set[str], Set[str]]] = {}
    for key in ("threats", "mitigations", "requirements"):
        item = props[key]["items"]["properties"]
        out[key] = (set(item), set((item.get("attributes") or {}).get("properties") or {}))
    acceptance = props["requirements"]["items"]["properties"]["acceptance"]["items"]["properties"]
    out["acceptance"] = (set(acceptance), set())
    return out


GWT_RE = re.compile(r"^\s*given\b[\s:]*(?P<given>.+?)[,;]?\s+when\b[\s:]*(?P<when>.+?)[,;]?\s+then\b[\s:]*(?P<then>.+?)\s*$",
                    re.I | re.S)


GWT_COMMA_RE = re.compile(r"^\s*given\b[\s:]*(?P<given>.+?),\s*when\b[\s:]*(?P<when>.+?),\s*then\b[\s:]*(?P<then>.+?)\s*$",
                          re.I | re.S)


def normalize_acceptance(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Split acceptance scenarios written as one sentence ("Given …, when …, then …") into {given, when, then}.
    A string that does not follow the form is left for the schema to reject."""
    def fix(items: Any) -> Any:
        if not isinstance(items, list):
            return items
        out = []
        for ac in items:
            m = (GWT_COMMA_RE.match(ac) or GWT_RE.match(ac)) if isinstance(ac, str) else None
            out.append({k: m.group(k).strip() for k in ("given", "when", "then")} if m else ac)
        return out
    for r in doc.get("requirements") or []:
        if isinstance(r, dict) and "acceptance" in r:
            r["acceptance"] = fix(r["acceptance"])
    for reqs in ((doc.get("append") or {}).get("requirements") or {}).values() if isinstance(doc.get("append"), dict) else []:
        if isinstance(reqs, dict) and "acceptance" in reqs:
            reqs["acceptance"] = fix(reqs["acceptance"])
    return doc


def unknown_key_errors(doc: Dict[str, Any], where: str = "", existing: Optional[Dict[str, Any]] = None) -> List[str]:
    """Keys the schema does not know inside threats, mitigations, requirements, and acceptance scenarios.

    A flow-style mapping with an unquoted comma (`{name: Read, write}`) parses into a junk key with a null value,
    and a misspelt key would silently be ignored; both are refused here, naming the key. `attributes` stay open
    for extension: only a null-valued unknown key there (the flow-style signature) is refused, unless the doc is a
    patch (`existing` given) and the key exists on that entity, where null deletes it."""
    errs: List[str] = []
    keys = _schema_keys()
    for key in ("threats", "mitigations", "requirements"):
        top, attrs = keys[key]
        for item in doc.get(key) or []:
            if not isinstance(item, dict):
                continue
            loc = f"{where}{key}[{item.get('id', '?')}]"
            errs += [f"{loc}: unknown key '{k}'" for k in item if k not in top]
            at = item.get("attributes")
            if isinstance(at, dict):
                had = ((index_by_id((existing or {}).get(key)).get(item.get("id")) or {}).get("attributes") or {})
                errs += [f"{loc}.attributes: unknown key '{k}' with no value (an unquoted comma in flow style?)"
                         for k, v in at.items() if k not in attrs and v is None and k not in had]
            for n, ac in enumerate(item.get("acceptance") or [] if key == "requirements" else []):
                if isinstance(ac, dict):
                    errs += [f"{loc}.acceptance[{n}]: unknown key '{k}' (expected given, when, then)"
                             for k in ac if k not in keys["acceptance"][0]]
    return errs


def reference_errors(view: Dict[str, Any]) -> List[str]:
    errs: List[str] = []
    ts = view.get("threatspec") or {}
    actors = index_by_id(ts.get("actors"))
    tzs = index_by_id(view.get("trustZones"))
    assets = index_by_id(view.get("assets"))
    comps = index_by_id(view.get("components"))
    threats = index_by_id(view.get("threats"))
    mits = index_by_id(view.get("mitigations"))
    reqs = index_by_id(view.get("requirements"))
    nodes = set(actors) | set(comps) | set(tzs)

    def need(ref: Any, table: Dict[str, Any], where: str, kind: str) -> None:
        if ref is not None and ref not in table:
            errs.append(f"{where} references unknown {kind} '{ref}'")

    def threat_refs(refs: List[Dict[str, Any]], where: str) -> None:
        for tr in refs or []:
            need(tr.get("threat"), threats, where, "threat")
            for mr in tr.get("mitigations") or []:
                need(mr.get("mitigation"), mits, where, "mitigation")

    for c in view.get("components") or []:
        where = f"component {c.get('id')}"
        parent = c.get("parent") or {}
        if "trustZone" in parent:
            need(parent["trustZone"], tzs, where, "trust zone")
        if "component" in parent:
            need(parent["component"], comps, where, "component")
        for a in c.get("assets") or []:
            need(a, assets, where, "asset")
        threat_refs(c.get("threats"), where)
        for tool in (c.get("attributes") or {}).get("tools") or []:
            need(tool, assets, where, "asset (tool)")
    for f in view.get("dataflows") or []:
        where = f"dataflow {f.get('id')}"
        for end in ("source", "destination"):
            if f.get(end) not in nodes:
                errs.append(f"{where} {end} '{f.get(end)}' is not a known component, actor, or trust zone")
        for a in f.get("assets") or []:
            need(a, assets, where, "asset")
        for tz in (f.get("attributes") or {}).get("crosses") or []:
            need(tz, tzs, where, "trust zone")
        threat_refs(f.get("threats"), where)
    for t in view.get("threats") or []:
        where = f"threat {t.get('id')}"
        at = t.get("attributes") or {}
        if at.get("actor"):
            need(at["actor"], actors, where, "actor")
        for a in at.get("assets") or []:
            need(a, assets, where, "asset")
        for el in at.get("elements") or []:
            if el not in nodes and el not in index_by_id(view.get("dataflows")):
                errs.append(f"{where} element '{el}' is not a known component, actor, trust zone, or dataflow")
        if at.get("superseded_by"):
            need(at["superseded_by"], threats, where, "threat")
    for m in view.get("mitigations") or []:
        where = f"mitigation {m.get('id')}"
        at = m.get("attributes") or {}
        for t in at.get("threats") or []:
            need(t, threats, where, "threat")
        for r in at.get("requirements") or []:
            need(r, reqs, where, "requirement")
    for r in view.get("requirements") or []:
        where = f"requirement {r.get('id')}"
        for m in r.get("mitigations") or []:
            need(m, mits, where, "mitigation")
    for v in view.get("verification") or []:
        need(v.get("requirement"), reqs, f"verification {v.get('id')}", "requirement")
    for d in view.get("decisions") or []:
        need(d.get("threat"), threats, f"decision {d.get('id')}", "threat")
    return errs


# --------------------------------------------------------------------------- tasks & spec parsing

def parse_tasks(path: Optional[Path]) -> List[Dict[str, Any]]:
    if not path or not path.exists():
        return []
    out = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        m = TASK_RE.match(line)
        if not m:
            continue
        done, tid, rest = m.group(1).lower() == "x", m.group(2), m.group(3)
        tagged = {sr for group in SR_TAG_RE.findall(rest) for sr in SR_RE.findall(group)}
        out.append({"id": tid, "done": done, "line": n, "text": rest.strip(), "srs": sorted(tagged),
                    "mentions": sorted(set(SR_RE.findall(rest)) - tagged)})
    return out


def tasks_for_requirement(tasks: List[Dict[str, Any]], req: Dict[str, Any]) -> List[Dict[str, Any]]:
    declared = set(req.get("tasks") or [])
    rid = req.get("id")
    return [t for t in tasks if t["id"] in declared or rid in t["srs"]]


TEST_TASK_RE = re.compile(r"\b(?:tests?|testing|tested|specs?|fuzz(?:ing|er)?|property[- ]based|e2e|"
                          r"end-to-end|assert(?:s|ion)?)\b", re.I)


def is_test_task(text: str, cfg: Dict[str, Any]) -> bool:
    """A task that writes or extends a test: it says so, or it names a test source."""
    if TEST_TASK_RE.search(text):
        return True
    dirs, pats = test_dir_parts(cfg), test_patterns(cfg)
    return any(is_test_path(Path(evidence_path(m.group(1))).parts, dirs, pats)
               for m in PATH_TOKEN_RE.finditer(text.replace("\\", "/")))


def spec_entities(spec: Optional[Path]) -> List[str]:
    if not spec or not spec.exists():
        return []
    text = spec.read_text(encoding="utf-8")
    m = re.search(r"###\s*Key Entities.*?(?=\n##\s|\Z)", text, re.S)
    if not m:
        return []
    return [e.strip() for e in ENTITY_RE.findall(m.group(0)) if not e.strip().startswith("[")]


# --------------------------------------------------------------------------- checks

class Finding:
    def __init__(self, check: str, severity: str, location: str, summary: str, recommendation: str):
        self.check, self.severity, self.location, self.summary, self.recommendation = (
            check, severity, location, summary, recommendation)

    def as_dict(self) -> Dict[str, str]:
        return {"check": self.check, "severity": self.severity, "location": self.location,
                "summary": self.summary, "recommendation": self.recommendation}


def run_checks(paths: Paths, cfg: Dict[str, Any]) -> Tuple[List[Finding], Dict[str, Any]]:
    findings: List[Finding] = []
    model_path = paths.model
    if not model_path or not model_path.exists():
        findings.append(Finding("C1", "critical", MODEL_FILE, "threat-model.yaml is missing",
                                "Run the model command first"))
        return findings, {}
    model = load_model(model_path)
    loc = MODEL_FILE

    for e in schema_validate(model):
        findings.append(Finding("C1", "critical", loc, f"Schema: {e}", "Fix the model structure"))
    baseline = load_baseline(model, model_path)
    view = merged_view(model, baseline)
    for e in reference_errors(view):
        findings.append(Finding("C2", "critical", loc, e, "Point the reference at an existing id or add the entity"))
    for e in baseline_conflicts(model, baseline):
        findings.append(Finding("C2", "critical", loc, e, "Renumber the feature requirement (and its tags in tasks.md and tests)"))
    for e in baseline_missing(model, model_path):
        findings.append(Finding("C2", "critical", loc, e, "Point extends at the project baseline"))

    profiles = load_profiles(model_profiles(model, cfg))
    levels, matrix = severity_matrix(profiles)
    mits_by_threat: Dict[str, List[str]] = {}
    for m in view.get("mitigations") or []:
        for t in (m.get("attributes") or {}).get("threats") or []:
            mits_by_threat.setdefault(t, []).append(m["id"])
    decisions_by_threat = {d.get("threat"): d for d in view.get("decisions") or []}
    mit_kinds = {m.get("id"): (m.get("attributes") or {}).get("kind") for m in view.get("mitigations") or []}
    reqs_by_mit: Dict[str, List[str]] = {}
    for r in view.get("requirements") or []:
        for m in r.get("mitigations") or []:
            reqs_by_mit.setdefault(m, []).append(r["id"])
    for m in view.get("mitigations") or []:
        for r in (m.get("attributes") or {}).get("requirements") or []:
            reqs_by_mit.setdefault(m["id"], []).append(r)

    # C3 threats without mitigation or decision; C10 severity consistency
    for t in model.get("threats") or []:
        at = t.get("attributes") or {}
        tid = t.get("id")
        if at.get("status") == "retired":
            continue
        if is_clarification(t):
            findings.append(Finding("C12", "medium", f"{loc}#{tid}",
                                    f"Threat '{tid}' needs clarification: {t.get('name', '')}",
                                    "Resolve the question in the spec (clarify command), then re-run the model command"))
            continue
        computed = compute_severity(t, levels, matrix)
        stated = at.get("severity")
        override = at.get("severity_override") or {}
        if stated and stated != computed and not override.get("reason"):
            findings.append(Finding("C10", "low", f"{loc}#{tid}",
                                    f"Stated severity '{stated}' differs from matrix result '{computed}'",
                                    "Adjust likelihood/impact or add severity_override.reason"))
        effective = override.get("level") or stated or computed
        tm = [mit_kinds.get(m) for m in mits_by_threat.get(tid) or []]
        if tm and all(k == "deterrent" for k in tm) and tid not in decisions_by_threat:
            findings.append(Finding("C3", "medium", f"{loc}#{tid}",
                                    f"Threat '{tid}' ({effective}) is mitigated only by deterrents, which neither prevent nor detect it",
                                    "Add a preventive or detective mitigation, or record a decision"))
        if not mits_by_threat.get(tid) and tid not in decisions_by_threat:
            sev = "critical" if SEVERITY_ORDER.get(effective, 0) >= 2 or at.get("constitution") else "high"
            findings.append(Finding("C3", sev, f"{loc}#{tid}",
                                    f"Threat '{tid}' ({effective}) has no mitigation and no accepted/transferred decision",
                                    "Add a mitigation with an SR-### or record a decision with owner and expiry"))

    # C4 mitigations without requirement
    for m in model.get("mitigations") or []:
        if (m.get("attributes") or {}).get("status") == "rejected":
            continue
        if not reqs_by_mit.get(m["id"]):
            findings.append(Finding("C4", "high", f"{loc}#{m['id']}",
                                    f"Mitigation '{m['id']}' has no security requirement",
                                    "Derive an SR-### with acceptance criteria"))

    # C5 requirements without task; C6 without verification (HIGH only once converge has run for the feature)
    tasks = parse_tasks(paths.tasks)
    converged_once = bool(model.get("verification")) or bool(
        paths.security and (paths.security / "convergence-report.json").exists())
    verifications: Dict[str, List[Dict[str, Any]]] = {}
    for v in view.get("verification") or []:
        verifications.setdefault(v.get("requirement"), []).append(v)
    threat_sev: Dict[str, str] = {t["id"]: effective_severity(t, levels, matrix) for t in view.get("threats") or []}
    mit_index = index_by_id(view.get("mitigations"))
    for r in model.get("requirements") or []:
        rid = r["id"]
        linked_threats = [t for m in r.get("mitigations") or [] for t in (mit_index.get(m, {}).get("attributes") or {}).get("threats") or []]
        worst = max((SEVERITY_ORDER.get(threat_sev.get(t, "low"), 0) for t in linked_threats), default=0)
        if paths.tasks and paths.tasks.exists() and not tasks_for_requirement(tasks, r):
            untagged = [t for t in tasks if rid in t["mentions"] and not t["srs"]]  # tagged for another SR: a cross-reference
            if untagged:
                where = ", ".join(f"tasks.md:{t['line']} ({t['id']})" for t in untagged)
                findings.append(Finding("C5", "medium", f"{loc}#{rid}", f"Requirement '{rid}' appears untagged in {where}",
                                        f"Write the tag `[{rid}]` in the task; a prose mention does not link it"))
            else:
                findings.append(Finding("C5", "high", f"{loc}#{rid}", f"Requirement '{rid}' has no task in tasks.md",
                                        f"Add a task tagged [{rid}] or list task ids under requirements[].tasks"))
        elif paths.tasks and paths.tasks.exists() and (r.get("method") or "test") == "test":
            rtasks = tasks_for_requirement(tasks, r)
            if not any(is_test_task(t["text"], cfg) for t in rtasks):
                findings.append(Finding("C5", "low", f"{loc}#{rid}",
                                        f"Requirement '{rid}' (method: test) has task(s) {', '.join(t['id'] for t in rtasks)} "
                                        "but none of them writes a test",
                                        f"Tag the task that writes its test `[{rid}]`, or add one"))
        if not verifications.get(rid):
            # Phase-aware: unverified is only urgent once implementation claims to be done.
            rtasks = tasks_for_requirement(tasks, r)
            if rtasks and all(t["done"] for t in rtasks):
                sev, note = ("high" if worst >= 2 and converged_once else "medium"), "all tasks are done but nothing verifies it"
                if worst >= 2 and not converged_once:
                    note += "; HIGH once converge has run"
            elif rtasks and any(t["done"] for t in rtasks):
                sev, note = "medium", "implementation in progress"
            else:
                sev, note = "low", "implementation not started"
            findings.append(Finding("C6", sev, f"{loc}#{rid}",
                                    f"Requirement '{rid}' has no verification entry ({note})",
                                    "Run the converge command after implementation or record evidence"))

    # C7 decisions
    max_days = int((cfg.get("risk_acceptance") or {}).get("max_duration_days", 180))
    require_owner = bool((cfg.get("risk_acceptance") or {}).get("require_owner", True))
    for d in model.get("decisions") or []:
        did = d.get("id")
        missing = [k for k in ("owner", "rationale", "expires") if not d.get(k)]
        if not require_owner and "owner" in missing:
            missing.remove("owner")
        if missing:
            findings.append(Finding("C7", "high", f"{loc}#{did}", f"Decision '{did}' is missing {', '.join(missing)}",
                                    "Complete the decision record"))
            continue
        try:
            exp = _dt.date.fromisoformat(str(d["expires"]))
        except ValueError:
            findings.append(Finding("C7", "high", f"{loc}#{did}", f"Decision '{did}' has an invalid expiry", "Use YYYY-MM-DD"))
            continue
        if exp < today():
            findings.append(Finding("C7", "high", f"{loc}#{did}", f"Decision '{did}' expired on {exp}",
                                    "Re-decide, mitigate, or extend with a new rationale"))
        elif (exp - today()).days > max_days:
            latest = today() + _dt.timedelta(days=max_days)
            findings.append(Finding("C7", "medium", f"{loc}#{did}",
                                    f"Decision '{did}' expires {exp}, beyond risk_acceptance.max_duration_days "
                                    f"({max_days} days from today: {latest} at the latest)",
                                    f"Set expires to {latest} or earlier in threat-model.yaml (decisions are human-owned: "
                                    "a re-merge never changes them)"))

    # C8 spec entities absent from model
    names = " ".join(str(i.get("name", "")) + " " + str(i.get("id", "")) + " " + json.dumps(i.get("attributes") or {})
                     for k in ("assets", "components", "dataflows") for i in view.get(k) or []).lower()
    excluded = {str(e.get("entity", "")).lower(): e.get("reason", "") for e in (model.get("threatspec") or {}).get("exclusions") or []}
    for ent in spec_entities(paths.spec):
        if ent.lower() in excluded:
            continue  # deliberately out of scope, with a recorded reason
        if ent.lower() not in names and ent.lower().replace(" ", "-") not in names:
            findings.append(Finding("C8", "medium", "spec.md#Key-Entities",
                                    f"Key entity '{ent}' is not represented in the threat model",
                                    f"Add it as an asset or component, or list it under threatspec.exclusions with a reason "
                                    f"(e.g. an operation, not data): {{entity: {ent}, reason: ...}}"))

    # C9 drift
    records = recorded_sources(model)
    recorded = {k: v.get("sha256") for k, v in records.items()}
    for src in sources_for(paths):
        if recorded.get(src["path"]) and recorded[src["path"]] != src["sha256"]:
            changes = section_changes(records[src["path"]], src)
            what = f": {', '.join(changes)}" if changes else ""
            findings.append(Finding("C9", "medium", src["path"], f"{src['path']} changed since the model was generated{what}",
                                    drift_advice(src["path"], changes, feature_label(paths.repo, paths.feature))))
        elif not recorded.get(src["path"]):
            findings.append(Finding("C9", "low", src["path"], f"{src['path']} was not hashed when the model was generated",
                                    "Re-run the model command"))

    threatened: Dict[str, List[str]] = {}
    for t in model.get("threats") or []:
        at = t.get("attributes") or {}
        if at.get("technique") and at.get("status") != "retired" and not is_clarification(t):
            threatened.setdefault(at["technique"], []).append(t["id"])

    # C11 not-applicable dispositions whose surface exists
    surfaces = set((model.get("threatspec") or {}).get("surfaces") or [])
    tech_surfaces: Dict[str, List[str]] = {}
    for prof in profiles:
        for tech in prof.get("techniques") or []:
            tech_surfaces[tech["id"]] = tech.get("surfaces") or []
    for disp in (view.get("threatspec") or {}).get("dispositions") or []:
        if disp.get("disposition") != "not-applicable":
            continue
        if disp.get("inherited") and disp.get("technique") in threatened:
            continue  # the feature evaluated the technique and found a threat: that overrides the baseline
        needed = tech_surfaces.get(disp.get("technique"), [])
        if needed and all(s in surfaces for s in needed):
            origin = " (inherited from the baseline)" if disp.get("inherited") else ""
            findings.append(Finding("C11", "medium", f"{loc}#dispositions/{disp.get('technique')}",
                                    f"Technique '{disp.get('technique')}' is marked not-applicable{origin} but its surfaces {needed} are present",
                                    "Evaluate the technique for this feature: a threat or a feature disposition overrides the baseline"
                                    if origin else "Evaluate the technique or remove the surface"))

    # C13 technique both dispositioned and threatened
    for disp in (model.get("threatspec") or {}).get("dispositions") or []:
        tech = disp.get("technique")
        if tech in threatened:
            findings.append(Finding("C13", "medium", f"{loc}#dispositions/{tech}",
                                    f"Technique '{tech}' is {disp.get('disposition')} but threat "
                                    f"{', '.join(f'`{t}`' for t in sorted(threatened[tech]))} uses it",
                                    "Remove the disposition, or retire the threat if the technique does not apply"))

    # C15 techniques whose surfaces are present but that no threat or disposition evaluates (e.g. added by an upgrade)
    view_threatened = {(t.get("attributes") or {}).get("technique") for t in view.get("threats") or []
                       if (t.get("attributes") or {}).get("status") != "retired" and not is_clarification(t)}
    view_disposed = {d.get("technique") for d in (view.get("threatspec") or {}).get("dispositions") or []}
    for prof in profiles:
        for tech in prof.get("techniques") or []:
            tid_ = tech["id"]
            needed = tech.get("surfaces") or []
            if tid_ in view_threatened or tid_ in view_disposed or not all(sf in surfaces for sf in needed):
                continue
            since = f", added in ThreatSpec {tech['since']}" if tech.get("since") else ""
            findings.append(Finding(
                "C15", "medium" if needed else "low", f"{loc}#techniques/{tid_}",
                f"Technique '{tid_}' ({tech.get('category')}{since}) is not evaluated: "
                + (f"its surfaces {', '.join(needed)} are present" if needed else "it applies to every model")
                + " but no threat uses it and no disposition records it",
                "Re-run the model command to evaluate it, or record "
                f"`{{technique: {tid_}, disposition: no-threat-detected | not-applicable, reason: ...}}` "
                "under threatspec.dispositions"))

    findings += bare_shared_ids(paths, cfg, [r["id"] for r in model.get("requirements") or []])

    # C16 configuration that is silently ignored or contradicts the repository
    for sev, where, summary, rec in config_problems(paths.repo, cfg, model):
        findings.append(Finding("C16", sev, where, summary, rec))

    findings = aggregate_c6(findings, loc)
    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.check, f.location))
    metrics = summarize(view, model, tasks, verifications, findings, levels, matrix)
    return findings, metrics


def aggregate_c6(findings: List[Finding], loc: str) -> List[Finding]:
    """Collapse the pre-implementation 'not started' C6 rows into one line so the report stays readable."""
    pending = [f for f in findings if f.check == "C6" and f.severity == "low"]
    if len(pending) <= 3:
        return findings
    ids = [f.location.split("#", 1)[1] for f in pending]
    rest = [f for f in findings if f not in pending]
    rest.append(Finding("C6", "low", f"{loc}#requirements",
                        f"{len(ids)} requirements have no verification entry yet (implementation not started): {', '.join(ids)}",
                        "Expected before implementation; run the converge command afterwards"))
    return rest


def summarize(view: Dict[str, Any], model: Dict[str, Any], tasks: List[Dict[str, Any]],
              verifications: Dict[str, List[Dict[str, Any]]], findings: List[Finding],
              levels: Dict[str, int], matrix: Dict[str, Dict[str, str]]) -> Dict[str, Any]:
    active = [t for t in model.get("threats") or [] if (t.get("attributes") or {}).get("status") != "retired"]
    threats = [t for t in active if not is_clarification(t)]
    clarifications = [t for t in active if is_clarification(t)]
    by_status: Dict[str, int] = {}
    by_sev: Dict[str, int] = {}
    for t in threats:
        at = t.get("attributes") or {}
        by_status[at.get("status", "open")] = by_status.get(at.get("status", "open"), 0) + 1
        sev = effective_severity(t, levels, matrix)  # a threat with only risk.likelihood/impact still has one
        by_sev[sev] = by_sev.get(sev, 0) + 1
    own = {t.get("id") for t in model.get("threats") or []}
    base_by_sev: Dict[str, int] = {}
    for t in view.get("threats") or []:
        if t.get("id") in own or (t.get("attributes") or {}).get("status") == "retired" or is_clarification(t):
            continue
        sev = effective_severity(t, levels, matrix)
        base_by_sev[sev] = base_by_sev.get(sev, 0) + 1
    reqs = model.get("requirements") or []
    with_tasks = sum(1 for r in reqs if tasks_for_requirement(tasks, r))
    latest = latest_verification({"verification": [v for vs in verifications.values() for v in vs]})
    verified = sum(1 for r in reqs if is_verified(latest.get(r["id"])))
    counts: Dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {
        "threats": len(threats), "needs_clarification": len(clarifications),
        "threats_by_status": by_status, "threats_by_severity": by_sev,
        "baseline_threats": sum(base_by_sev.values()), "baseline_threats_by_severity": base_by_sev,
        "mitigations": len(model.get("mitigations") or []),
        "requirements": len(reqs), "requirements_with_tasks": with_tasks, "requirements_verified": verified,
        "decisions": len(model.get("decisions") or []),
        "findings": counts,
    }


def worst_severity(findings: List[Finding]) -> str:
    return max((f.severity for f in findings), key=lambda s: SEVERITY_ORDER.get(s, 0), default="none")


def exit_code_for(findings: List[Finding], strict: bool) -> int:
    worst = worst_severity(findings)
    if worst == "critical":
        return 2
    if worst == "high" or (strict and worst == "medium"):
        return 1
    return 0


def severity_counts(counts: Dict[str, int]) -> str:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return ", ".join(f"{k} {v}" for k, v in sorted(counts.items(), key=lambda kv: (order.get(kv[0], 9), kv[0])))


def report_md(findings: List[Finding], metrics: Dict[str, Any], paths: Paths, enforcement: str) -> str:
    lines = ["## ThreatSpec Check Report", ""]
    lines.append(f"Feature: `{feature_label(paths.repo, paths.feature) if paths.feature else '?'}` (from {FEATURE_SOURCE['how']}) · "
                 f"Model: `{MODEL_FILE}` · Enforcement: `{enforcement}`")
    lines.append("")
    if findings:
        lines += ["| ID | Check | Severity | Location | Summary | Recommendation |", "|---|---|---|---|---|---|"]
        for i, f in enumerate(findings, 1):
            lines.append(f"| F{i} | {f.check} | {f.severity.upper()} | `{f.location}` | {f.summary} | {f.recommendation} |")
    else:
        lines.append("No findings. The security chain is structurally complete.")
    lines += ["", "**Metrics**", ""]
    for k in ("threats", "mitigations", "requirements", "requirements_with_tasks", "requirements_verified", "decisions"):
        lines.append(f"- {k.replace('_', ' ')}: {metrics.get(k, 0)}")
    if metrics.get("threats_by_severity"):
        lines.append("- threats by severity: " + severity_counts(metrics["threats_by_severity"]))
    if metrics.get("baseline_threats"):
        lines.append(f"- inherited from the baseline: {metrics['baseline_threats']} threats ("
                     + severity_counts(metrics["baseline_threats_by_severity"]) + ")")
    if metrics.get("findings"):
        lines.append("- findings: " + ", ".join(f"{k} {v}" for k, v in sorted(metrics["findings"].items(), key=lambda kv: -SEVERITY_ORDER.get(kv[0], 0))))
    worst = worst_severity(findings)
    lines += ["", "**Next actions**", ""]
    if worst == "critical":
        lines.append("- CRITICAL findings exist. " + ("Do NOT proceed to implement until resolved (enforcement: strict)." if enforcement == "strict" else "Resolve before implementing."))
    elif worst in ("high", "medium"):
        lines.append("- Resolve HIGH findings before implementation; MEDIUM may proceed with a note.")
    else:
        lines.append("- Proceed.")
    return "\n".join(lines) + "\n"


def report_sarif(findings: List[Finding], paths: Paths) -> str:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    rules = {}
    results = []
    for f in findings:
        rules.setdefault(f.check, {"id": f.check, "name": f"threatspec/{f.check}",
                                   "shortDescription": {"text": CHECK_NAMES.get(f.check, f.check)}})
        uri = f.location.split("#", 1)[0]
        if paths.feature:
            uri = (paths.feature / uri).relative_to(paths.repo).as_posix() if (paths.feature / uri).exists() else uri
        physical: Dict[str, Any] = {"artifactLocation": {"uri": uri.replace(os.sep, "/")}}
        line = re.fullmatch(r"L(\d+)", f.location.split("#", 1)[1]) if "#" in f.location else None
        if line:
            physical["region"] = {"startLine": int(line.group(1))}
        results.append({
            "ruleId": f.check, "level": level.get(f.severity, "warning"),
            "message": {"text": f"{f.summary}. {f.recommendation}"},
            "locations": [{"physicalLocation": physical}],
            "properties": {"severity": f.severity, "fragment": f.location.split("#", 1)[1] if "#" in f.location else ""},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "threatspec", "version": VERSION,
                                       "informationUri": "https://github.com/hupe1980/spec-kit-threatspec",
                                       "rules": list(rules.values())}},
                  "results": results}],
    }
    return json.dumps(sarif, indent=2) + "\n"


CHECK_NAMES = {
    "C1": "Schema validation", "C2": "Dangling or conflicting reference", "C3": "Threat without mitigation or decision",
    "C4": "Mitigation without requirement", "C5": "Requirement without task", "C6": "Requirement without verification",
    "C7": "Incomplete or expired decision", "C8": "Spec entity missing from model", "C9": "Source drift",
    "C10": "Severity inconsistent with matrix", "C11": "Not-applicable disposition with surface present",
    "C12": "Threat needs clarification", "C13": "Technique both dispositioned and threatened",
    "C14": "Bare SR id in source shared by several features", "C15": "Technique not evaluated",
    "C16": "Configuration problem",
}


# --------------------------------------------------------------------------- coverage

def coverage(paths: Paths, cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Mechanical cross-reference: technique × surface × threat/disposition, and SR → threats/mitigations/tasks/verification."""
    model = load_model(paths.model)
    view = merged_view(model, load_baseline(model, paths.model))
    ts = model.get("threatspec") or {}
    profiles = load_profiles(model_profiles(model, cfg))
    present = set(ts.get("surfaces") or [])
    dispositions = {d.get("technique"): d for d in (view.get("threatspec") or {}).get("dispositions") or []}
    by_tech: Dict[str, List[str]] = {}
    for t in view.get("threats") or []:
        at = t.get("attributes") or {}
        if at.get("status") != "retired" and not is_clarification(t):
            by_tech.setdefault(at.get("technique", ""), []).append(t["id"])
    techniques = []
    for prof in profiles:
        for tech in prof.get("techniques") or []:
            needed = tech.get("surfaces") or []
            applicable = all(sf in present for sf in needed)
            threats = by_tech.get(tech["id"], [])
            disp = dispositions.get(tech["id"])
            if threats:
                state = "threat"
            elif disp:
                state = disp.get("disposition") + (" (baseline)" if disp.get("inherited") else "")
            else:
                state = "uncovered" if applicable else "surface-absent"
            techniques.append({"profile": prof["profile"]["id"], "technique": tech["id"], "category": tech.get("category"),
                               "surfaces": needed, "surfaces_present": applicable, "state": state,
                               "threats": threats, "reason": (disp or {}).get("reason", "")})
    mits = index_by_id(view.get("mitigations"))
    tasks = parse_tasks(paths.tasks)
    latest_by_req = latest_verification(view)
    reqs = []
    for r in sorted(model.get("requirements") or [], key=lambda x: x["id"]):
        threats = sorted({t for m in r.get("mitigations") or [] for t in (mits.get(m, {}).get("attributes") or {}).get("threats") or []})
        rt = tasks_for_requirement(tasks, r)
        latest = latest_by_req.get(r["id"])
        reqs.append({"id": r["id"], "priority": r.get("priority", "P2"), "threats": threats,
                     "mitigations": r.get("mitigations") or [],
                     "tasks": [t["id"] + ("*" if t["done"] else "") for t in rt],
                     "verified": is_verified(latest),
                     "latest_verdict": (latest or {}).get("verdict")})
    clar = [t["id"] for t in model.get("threats") or []
            if is_clarification(t) and (t.get("attributes") or {}).get("status") != "retired"]
    return {"feature": paths.feature.name if paths.feature else None, "tasks_file": bool(paths.tasks and paths.tasks.exists()),
            "surfaces_present": sorted(present), "techniques": techniques, "requirements": reqs, "needs_clarification": clar,
            "uncovered": [t["technique"] for t in techniques if t["state"] == "uncovered"]}


def coverage_md(c: Dict[str, Any]) -> str:
    L = [f"## ThreatSpec Coverage — {c.get('feature')}", "", f"Surfaces present: {', '.join(c['surfaces_present']) or 'none recorded'}", "",
         "### Techniques", "", "| Profile | Technique | Category | Surfaces | Present | State | Threats | Reason |", "|---|---|---|---|---|---|---|---|"]
    for t in c["techniques"]:
        L.append(f"| {t['profile']} | {t['technique']} | {t['category']} | {', '.join(t['surfaces']) or '—'} | {'yes' if t['surfaces_present'] else 'no'} | "
                 f"**{t['state']}** | {', '.join(f'`{x}`' for x in t['threats']) or '—'} | {md_escape(t['reason'])} |")
    L += ["", "### Requirements", "", "| Requirement | Priority | Threats | Mitigations | Tasks | Verified? |", "|---|---|---|---|---|---|"]
    for r in c["requirements"]:
        tasks = ", ".join(r["tasks"]) if r["tasks"] else ("— (no tasks.md)" if not c["tasks_file"] else "— none —")
        L.append(f"| {r['id']} | {r['priority']} | {', '.join(f'`{x}`' for x in r['threats'])} | {', '.join(f'`{x}`' for x in r['mitigations'])} | {tasks} | "
                 f"{'yes' if r['verified'] else ('no (' + r['latest_verdict'] + ')' if r['latest_verdict'] else 'no')} |")
    if c["needs_clarification"]:
        L += ["", "Needs clarification (no requirement expected): " + ", ".join(f"`{x}`" for x in c["needs_clarification"])]
    if c["uncovered"]:
        L += ["", "**Uncovered techniques** (surfaces present, no threat, no disposition): " + ", ".join(c["uncovered"])]
    L.append("")
    return "\n".join(L)


# --------------------------------------------------------------------------- merge

HUMAN_THREAT_FIELDS = ("status", "severity_override", "notes", "superseded_by", "retired_reason")


STRUCTURE_LISTS = ("trustZones", "assets", "components", "dataflows")
ENTITY_LISTS = STRUCTURE_LISTS + ("threats", "mitigations", "requirements", "verification", "decisions")
HISTORY_LISTS = ("verification", "decisions")
RETIRED_DEFAULT = "Not present in the regenerated model"
# threatspec lists that a patch upserts by key instead of replacing
TS_KEYED_LISTS = {"actors": "id", "dispositions": "technique", "exclusions": "entity"}


def merge_patch(target: Any, patch: Any) -> Any:
    """RFC 7396 JSON Merge Patch: mappings merge recursively, `null` removes a key, everything else replaces."""
    if not isinstance(patch, dict):
        return copy.deepcopy(patch)
    out = copy.deepcopy(target) if isinstance(target, dict) else {}
    for k, v in patch.items():
        if v is None:
            out.pop(k, None)
        else:
            out[k] = merge_patch(out.get(k), v)
    return out


def apply_patch(existing: Dict[str, Any], patch: Dict[str, Any]) -> Tuple[Dict[str, Any], Set[str], List[str]]:
    """Turn a partial document into a complete incoming model.

    Entity lists are keyed by `id`: a listed entry is merged into the existing one (RFC 7396), an unknown id is
    added, and entries the patch does not mention stay as they are. `threatspec.actors`, `dispositions`, and
    `exclusions` are upserted by their key, `surfaces` are added, other `threatspec` keys replace. `remove:` lists
    ids to delete (structure, mitigations, requirements, actors), to retire (threats), or to drop (`surface:<id>`,
    `disposition:<technique>`, `exclusion:<entity>`). History (`verification`, `decisions`) is append-only.

    Returns (incoming, removed ids, errors).
    """
    errors: List[str] = []
    known = set(ENTITY_LISTS) | {"otmVersion", "project", "threatspec", "representations", "remove", "append"}
    for key in patch:
        if key not in known:
            errors.append(f"patch: unknown top-level key '{key}'")
    out = copy.deepcopy(existing)
    if isinstance(patch.get("project"), dict):
        out["project"] = merge_patch(out.get("project") or {}, patch["project"])
    if "representations" in patch:
        out["representations"] = copy.deepcopy(patch["representations"])

    for key in ENTITY_LISTS:
        entries = patch.get(key)
        if entries is None or entries == {}:
            continue  # `threats:`, `threats: {}` and `threats: []` all mean "no entries"
        if not isinstance(entries, list):
            errors.append(f"patch: {key} must be a list of entries with an id, e.g. `{key}: [{{id: ...}}]`, "
                          f"or `{key}: []` for none")
            continue
        current = index_by_id(out.get(key))
        for n, entry in enumerate(entries):
            if not isinstance(entry, dict) or not entry.get("id"):
                errors.append(f"patch: {key}[{n}] has no id")
                continue
            if key in HISTORY_LISTS and entry["id"] in current:
                if entry != current[entry["id"]]:
                    errors.append(f"patch: {key}[{entry['id']}] already exists; history is append-only "
                                  "(add a new entry instead of rewriting one)")
                continue
            current[entry["id"]] = merge_patch(current.get(entry["id"]), entry)
        out[key] = list(current.values())

    # append: {<list>: {<id>: {<field>: [items]}}} adds items to an entry's list without restating it
    append = patch.get("append") or {}
    if not isinstance(append, dict):
        errors.append("patch: append must map an entity list to {id: {field: [items]}}")
        append = {}
    for key, by_id in append.items():
        if key not in ENTITY_LISTS or key in HISTORY_LISTS or not isinstance(by_id, dict):
            errors.append(f"patch: append.{key} is not an entity list that can be appended to")
            continue
        current = index_by_id(out.get(key))
        for eid, fields in by_id.items():
            if eid not in current:
                errors.append(f"patch: append.{key}.{eid} matches nothing in the model")
                continue
            if not isinstance(fields, dict):
                errors.append(f"patch: append.{key}.{eid} must map fields to lists")
                continue
            top, attrs = _entity_fields(key)
            for field, items in fields.items():
                entry = current[eid]
                if field in top or (field in entry and field not in attrs):
                    target = entry
                elif field in attrs or field in (entry.get("attributes") or {}):
                    target = entry.setdefault("attributes", {})
                else:
                    errors.append(f"patch: append.{key}.{eid}.{field} is not a field of {key}")
                    continue
                have = target.get(field, [])
                if not isinstance(have, list) or not isinstance(items, list):
                    errors.append(f"patch: append.{key}.{eid}.{field}: both sides must be lists")
                    continue
                target[field] = have + [i for i in items if i not in have]

    ts = out.setdefault("threatspec", {})
    pts = patch.get("threatspec") or {}
    if not isinstance(pts, dict):
        errors.append("patch: threatspec must be a mapping")
        pts = {}
    for key, value in pts.items():
        if key in TS_KEYED_LISTS:
            field = TS_KEYED_LISTS[key]
            current = {i.get(field): i for i in ts.get(key) or [] if isinstance(i, dict)}
            for n, entry in enumerate(value or []):
                if not isinstance(entry, dict) or not entry.get(field):
                    errors.append(f"patch: threatspec.{key}[{n}] has no {field}")
                    continue
                current[entry[field]] = merge_patch(current.get(entry[field]), entry)
            ts[key] = list(current.values())
        elif key == "surfaces":
            ts["surfaces"] = list(dict.fromkeys([*(ts.get("surfaces") or []), *(value or [])]))
        elif key in ("profiles", "extends"):
            ts[key] = copy.deepcopy(value)
        elif key not in ("version", "generated", "sources"):  # engine-owned, recomputed on every merge
            errors.append(f"patch: unknown threatspec key '{key}'")

    removed: Set[str] = set()
    remove = patch.get("remove") or []
    if not isinstance(remove, list):
        errors.append("patch: remove must be a list of ids")
        remove = []
    owner = {i: key for key in ENTITY_LISTS for i in index_by_id(out.get(key))}
    ts_prefix = {"surface": ("surfaces", None), "disposition": ("dispositions", "technique"),
                 "exclusion": ("exclusions", "entity")}
    for rid in remove:
        rid = str(rid)
        prefix, _, rest = rid.partition(":")
        if rest and prefix in ts_prefix:
            key, field = ts_prefix[prefix]
            before = ts.get(key) or []
            after = [i for i in before if (i.get(field) if field else i) != rest]
            if len(after) == len(before):
                errors.append(f"patch: remove '{rid}' matches no {prefix}")
            ts[key] = after
        elif rid in index_by_id(ts.get("actors")):
            ts["actors"] = [a for a in ts["actors"] if a.get("id") != rid]
        elif rid not in owner:
            errors.append(f"patch: remove '{rid}' matches nothing in the model")
        elif owner[rid] in HISTORY_LISTS:
            errors.append(f"patch: remove '{rid}' rejected; {owner[rid]} entries are history and are never deleted")
        else:
            out[owner[rid]] = [i for i in out[owner[rid]] if i.get("id") != rid]  # threats come back retired
            removed.add(rid)
    return out, removed, errors


def merge_models(existing: Dict[str, Any], incoming: Dict[str, Any], paths: Paths,
                 profiles: List[Dict[str, Any]], removed: Iterable[str] = (),
                 notes: Optional[List[str]] = None, record_sources: bool = True) -> Tuple[Dict[str, Any], Dict[str, int]]:
    """Merge a complete incoming model. `removed` names mitigations/requirements that must not be carried over
    (and threats retired on request); `notes` collects what the merge dropped or kept on its own. With
    `record_sources` false the recorded spec.md/plan.md hashes are kept, so the merge acknowledges no drift."""
    removed = set(removed)
    notes = notes if notes is not None else []
    stats: Dict[str, Any] = {"added": 0, "updated": 0, "retired": 0, "kept": 0, "removed": 0}
    result = copy.deepcopy(incoming)
    result["otmVersion"] = existing.get("otmVersion") or incoming.get("otmVersion") or "0.2.0"
    result["project"] = deep_update(copy.deepcopy(existing.get("project") or {}), incoming.get("project") or {})
    ts_old = existing.get("threatspec") or {}
    ts_new = result.setdefault("threatspec", {})
    ts_new["version"] = "0.1"
    ts_new["generated"] = now_iso()
    ts_new["profiles"] = ts_new.get("profiles") or ts_old.get("profiles") or ["stride"]
    ts_new["extends"] = ts_new.get("extends", ts_old.get("extends"))
    current = sources_for(paths)
    if record_sources or not ts_old.get("sources"):
        ts_new["sources"] = current
    else:
        ts_new["sources"] = copy.deepcopy(list(recorded_sources(existing).values()))  # malformed entries dropped
        recorded = {k: v.get("sha256") for k, v in recorded_sources(existing).items()}
        changed = [x["path"] for x in current if recorded.get(x["path"]) != x["sha256"]]
        if changed:
            notes.append(f"source hashes kept; {', '.join(changed)} changed since they were recorded, so C9 stays "
                         "until the model accounts for the edit (`merge --patch --record-sources`) or `rehash`")
    for key in ("surfaces", "dispositions", "actors", "exclusions"):
        ts_new.setdefault(key, ts_old.get(key) or [])

    levels, matrix = severity_matrix(profiles)

    # threats: keep human fields, retire missing
    old_threats = index_by_id(existing.get("threats"))
    new_threats = index_by_id(result.get("threats"))
    for tid, old in old_threats.items():
        oat = old.get("attributes") or {}
        if tid in new_threats:
            nat = new_threats[tid].setdefault("attributes", {})
            for f in HUMAN_THREAT_FIELDS:
                if f in oat and f not in nat:
                    nat[f] = oat[f]
            if oat.get("status") in ("accepted", "transferred", "mitigated", "retired"):
                nat["status"] = oat["status"]
        else:
            retired = copy.deepcopy(old)
            rat = retired.setdefault("attributes", {})
            if rat.get("status") != "retired":
                rat["status"] = "retired"
                rat.setdefault("retired_reason", "Retired by patch" if tid in removed else RETIRED_DEFAULT)
                stats["retired"] += 1
            result.setdefault("threats", []).append(retired)
    for t in result.get("threats") or []:
        at = t.setdefault("attributes", {})
        at.setdefault("status", "open")
        if is_clarification(t):
            at["severity"] = "unrated"          # a question, not a rated threat
        elif not (at.get("severity_override") or {}).get("reason"):
            at["severity"] = compute_severity(t, levels, matrix)

    # mitigations: keep status; requirements: keep tasks; verification/decisions: union by id (existing wins)
    old_m = index_by_id(existing.get("mitigations"))
    for m in result.get("mitigations") or []:
        o = old_m.get(m["id"])
        if o:
            oat = o.get("attributes") or {}
            nat = m.setdefault("attributes", {})
            if "status" in oat and "status" not in nat:
                nat["status"] = oat["status"]
    # An incoming model that forgets a mitigation or requirement must not lose it (it may carry tasks and
    # verification history); deleting one is explicit: `merge --patch` with `remove:`.
    carried: List[str] = []
    new_m = set(index_by_id(result.get("mitigations")))
    for m in old_m.values():
        if m["id"] not in new_m and m["id"] not in removed:
            result.setdefault("mitigations", []).append(m)
            carried.append(m["id"])
    old_r = index_by_id(existing.get("requirements"))
    for r in result.get("requirements") or []:
        o = old_r.get(r["id"])
        if o and o.get("tasks") and not r.get("tasks"):
            r["tasks"] = o["tasks"]
    new_r = set(index_by_id(result.get("requirements")))
    for r in old_r.values():
        if r["id"] not in new_r and r["id"] not in removed:
            result.setdefault("requirements", []).append(r)
            carried.append(r["id"])
    if carried:
        notes.append("kept although absent from the incoming model: " + ", ".join(sorted(carried))
                     + " (to delete one, use `merge --patch` with a `remove:` list)")
    for key in ("verification", "decisions"):
        merged = index_by_id(existing.get(key))
        for item in result.get(key) or []:
            kept = merged.setdefault(item["id"], item)
            if key == "decisions" and kept is not item and kept != item:
                fields = sorted(k for k in set(kept) | set(item) if kept.get(k) != item.get(k))
                notes.append(f"{item['id']} differs from the incoming model in {', '.join(fields)} "
                             f"(incoming {', '.join(f'{k}: {item.get(k)!r}' for k in fields)}); decisions are "
                             "human-owned, so the existing one was kept: edit threat-model.yaml to change it")
        result[key] = list(merged.values())
    dropped: List[str] = []
    for key in STRUCTURE_LISTS:
        result.setdefault(key, [])
        gone = sorted(set(index_by_id(existing.get(key))) - set(index_by_id(result.get(key))))
        dropped += [g for g in gone if g not in removed]
    if dropped:
        notes.append("dropped because absent from the incoming model: " + ", ".join(dropped)
                     + " (a full merge replaces the structure lists; use `merge --patch` to change single entries)")
    # stats cover every entity kind, so a patch that only touches a mitigation or a component is visible
    newly_retired = {t["id"] for t in result.get("threats") or []
                     if (t.get("attributes") or {}).get("status") == "retired"
                     and ((old_threats.get(t["id"]) or {}).get("attributes") or {}).get("status") != "retired"}
    sections: Dict[str, Dict[str, int]] = {}

    def count(section: str, old: Dict[Any, Any], new: Dict[Any, Any], retired: Set[str] = frozenset()) -> None:
        c = {"added": len(set(new) - set(old)), "removed": len(set(old) - set(new)), "updated": 0, "kept": 0,
             "retired": len(retired & set(new))}
        for i in set(old) & set(new):
            if i not in retired:
                c["updated" if new[i] != old[i] else "kept"] += 1
        for k in ("added", "removed", "updated", "kept"):
            stats[k] += c[k]
        if any(c[k] for k in ("added", "removed", "updated", "retired")):
            sections[section] = {k: v for k, v in c.items() if v}

    for key in ENTITY_LISTS:
        count(key, index_by_id(existing.get(key)), index_by_id(result.get(key)), newly_retired if key == "threats" else set())
    for key, field in (("actors", "id"), ("dispositions", "technique"), ("exclusions", "entity")):
        def keyed(m: Dict[str, Any]) -> Dict[Any, Any]:
            return {i.get(field): i for i in (m.get("threatspec") or {}).get(key) or [] if isinstance(i, dict)}
        count(f"threatspec.{key}", keyed(existing), keyed(result))
    count("threatspec.surfaces", {x: x for x in ts_old.get("surfaces") or []}, {x: x for x in ts_new.get("surfaces") or []})
    stats["sections"] = sections  # type: ignore[assignment]
    return result, stats


# --------------------------------------------------------------------------- techniques

def profile_catalog(names: Sequence[str]) -> List[Dict[str, Any]]:
    """The parts of each profile a model author needs, in a stable shape."""
    out = []
    missing = [n for n in names if not (PROFILES_DIR / f"{n}.yaml").exists()]
    if missing:
        available = ", ".join(sorted(p.stem for p in PROFILES_DIR.glob("*.yaml")))
        raise SystemExit(f"threatspec: unknown profile(s): {', '.join(missing)} (available: {available})")
    for prof in load_profiles(names):
        meta = prof.get("profile") or {}
        out.append({
            "profile": meta.get("id"), "name": meta.get("name"), "version": str(meta.get("version", "")),
            "foundation": meta.get("foundation"),
            "element_kinds": prof.get("element_kinds") or [],
            "asset_types": prof.get("asset_types") or [],
            "surfaces": prof.get("surfaces") or [],
            "techniques": [{"id": t["id"], "name": t.get("name"), "category": t.get("category"),
                            "applies_to": t.get("applies_to") or [], "surfaces": t.get("surfaces") or [],
                            "cwes": t.get("cwes") or [], "mappings": t.get("mappings") or {},
                            "mitigations": t.get("mitigations") or [], "hints": t.get("hints") or []}
                           for t in prof.get("techniques") or []],
            "mitigation_patterns": prof.get("mitigation_patterns") or [],
        })
    return out


def catalog_md(catalog: List[Dict[str, Any]]) -> str:
    L: List[str] = []
    for c in catalog:
        L += [f"## Profile `{c['profile']}`: {c['name']} (v{c['version']})", ""]
        if c["foundation"]:
            L += [f"Foundation: {c['foundation']}", ""]
        if c["element_kinds"]:
            L += [f"Element kinds: {', '.join(c['element_kinds'])}", ""]
        L += ["### Asset types", "", "| Id | Description |", "|---|---|"]
        L += [f"| `{a['id']}` | {md_escape(a.get('description'))} |" for a in c["asset_types"]]
        L += ["", "### Surfaces", "", "| Id | Present when |", "|---|---|"]
        L += [f"| `{s['id']}` | {md_escape(s.get('description'))} |" for s in c["surfaces"]]
        L += ["", "### Techniques", "",
              "| Id | Name | Category | Applies to | Requires surfaces | CWEs | Mappings | Suggested mitigations |",
              "|---|---|---|---|---|---|---|---|"]
        for t in c["techniques"]:
            maps = "; ".join(f"{k}: {', '.join(v)}" for k, v in sorted(t["mappings"].items())) or "—"
            L.append(f"| `{t['id']}` | {md_escape(t['name'])} | {t['category']} | {', '.join(t['applies_to']) or '—'} | "
                     f"{', '.join(t['surfaces']) or '— (always)'} | {', '.join(t['cwes']) or '—'} | {maps} | "
                     f"{', '.join(t['mitigations']) or '—'} |")
        hinted = [t for t in c["techniques"] if t["hints"]]
        if hinted:
            L += ["", "### Check hints", ""]
            L += [f"- `{t['id']}`: {h}" for t in hinted for h in t["hints"]]
        L += ["", "### Mitigation patterns", "", "| Id | Name | Kind |", "|---|---|---|"]
        L += [f"| `{m['id']}` | {md_escape(m.get('name'))} | {m.get('kind', '')} |" for m in c["mitigation_patterns"]]
        L.append("")
    return "\n".join(L)


# --------------------------------------------------------------------------- render

def md_escape(text: Any) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ")


def mermaid(view: Dict[str, Any]) -> str:
    lines = ["flowchart LR"]
    comps = view.get("components") or []
    by_tz: Dict[str, List[Dict[str, Any]]] = {}
    for c in comps:
        by_tz.setdefault((c.get("parent") or {}).get("trustZone", ""), []).append(c)

    def node_id(i: str) -> str:
        return re.sub(r"[^A-Za-z0-9_]", "_", i)

    for a in (view.get("threatspec") or {}).get("actors") or []:
        lines.append(f'    {node_id(a["id"])}(["{md_escape(a.get("name", a["id"]))}"])')
    for tz in view.get("trustZones") or []:
        lines.append(f'    subgraph {node_id(tz["id"])}["{md_escape(tz.get("name", tz["id"]))}"]')
        for c in by_tz.get(tz["id"], []):
            shape = "[(" if c.get("type") in ("datastore", "database", "vector-store") else "["
            close = ")]" if shape == "[(" else "]"
            lines.append(f'        {node_id(c["id"])}{shape}"{md_escape(c.get("name", c["id"]))}"{close}')
        lines.append("    end")
    for c in by_tz.get("", []):
        lines.append(f'    {node_id(c["id"])}["{md_escape(c.get("name", c["id"]))}"]')
    for f in view.get("dataflows") or []:
        arrow = "<-->" if f.get("bidirectional") else "-->"
        lines.append(f'    {node_id(f["source"])} {arrow}|"{md_escape(f.get("name", f["id"]))}"| {node_id(f["destination"])}')
    return "\n".join(lines)


def render_markdown(model: Dict[str, Any], view: Dict[str, Any], paths: Paths, cfg: Dict[str, Any]) -> str:
    ts = model.get("threatspec") or {}
    proj = model.get("project") or {}
    reqs = view.get("requirements") or []
    tasks = parse_tasks(paths.tasks)
    ver: Dict[str, List[Dict[str, Any]]] = {}
    for v in view.get("verification") or []:
        ver.setdefault(v.get("requirement"), []).append(v)
    decisions = {d.get("threat"): d for d in view.get("decisions") or []}

    L: List[str] = []
    L.append(f"# Threat Model: {proj.get('name', proj.get('id', ''))}")
    L.append("")
    L.append(f"**Feature**: `{paths.feature.name if paths.feature else proj.get('id', '')}` · **Generated**: {ts.get('generated', '')} · "
             f"**Profiles**: {', '.join(ts.get('profiles') or [])} · **Canonical**: `{MODEL_FILE}`")
    L.append("")
    L.append("> Rendered by ThreatSpec. Edit `threat-model.yaml`, not this file.")
    L.append("")
    active = [t for t in view.get("threats") or [] if (t.get("attributes") or {}).get("status") != "retired"]
    threats = [t for t in active if not is_clarification(t)]
    clarifications = [t for t in active if is_clarification(t)]
    levels, matrix = severity_matrix(load_profiles(model_profiles(model, cfg)))
    own_threats = {t.get("id") for t in model.get("threats") or []}
    sev_of = {t["id"]: effective_severity(t, levels, matrix) for t in threats}
    sev_counts: Dict[str, int] = {}
    for t in threats:
        sev_counts[sev_of[t["id"]]] = sev_counts.get(sev_of[t["id"]], 0) + 1
    L.append("## Summary")
    L.append("")
    L.append("| Threats | Critical | High | Medium | Low | Needs clarification | Not applicable | Mitigations | Requirements | Decisions |")
    L.append("|---|---|---|---|---|---|---|---|---|---|")
    na = sum(1 for d in (view.get("threatspec") or {}).get("dispositions") or [] if d.get("disposition") == "not-applicable")
    L.append(f"| {len(threats)} | {sev_counts.get('critical', 0)} | {sev_counts.get('high', 0)} | {sev_counts.get('medium', 0)} | "
             f"{sev_counts.get('low', 0)} | {len(clarifications)} | {na} | {len(view.get('mitigations') or [])} | {len(reqs)} | {len(view.get('decisions') or [])} |")
    L.append("")
    if clarifications:
        L += ["### Needs clarification", ""]
        for t in clarifications:
            L.append(f"- `{t['id']}` — {md_escape(t.get('name'))} ({md_escape((t.get('attributes') or {}).get('source', ''))})")
        L.append("")

    actors = ts.get("actors") or (view.get("threatspec") or {}).get("actors") or []
    if actors:
        L += ["## Actors", "", "| ID | Name | Trust | Description |", "|---|---|---|---|"]
        for a in actors:
            L.append(f"| `{a['id']}` | {md_escape(a.get('name'))} | {a.get('trust', '')} | {md_escape(a.get('description', ''))} |")
        L.append("")
    if view.get("trustZones"):
        L += ["## Trust Zones", "", "| ID | Name | Trust rating | Description |", "|---|---|---|---|"]
        for z in view["trustZones"]:
            L.append(f"| `{z['id']}` | {md_escape(z.get('name'))} | {(z.get('risk') or {}).get('trustRating', '')} | {md_escape(z.get('description', ''))} |")
        L.append("")
    if view.get("assets"):
        L += ["## Assets", "", "| ID | Name | Type | Classification | C / I / A | Source |", "|---|---|---|---|---|---|"]
        for a in view["assets"]:
            at, r = a.get("attributes") or {}, a.get("risk") or {}
            L.append(f"| `{a['id']}` | {md_escape(a.get('name'))} | {at.get('type', '')} | {at.get('classification', '')} | "
                     f"{r.get('confidentiality', '-')} / {r.get('integrity', '-')} / {r.get('availability', '-')} | {md_escape(at.get('source', ''))} |")
        L.append("")
    if view.get("components"):
        L += ["## Components", "", "| ID | Name | Type | Trust zone | Source |", "|---|---|---|---|---|"]
        for c in view["components"]:
            L.append(f"| `{c['id']}` | {md_escape(c.get('name'))} | {c.get('type', '')} | `{(c.get('parent') or {}).get('trustZone', '')}` | "
                     f"{md_escape((c.get('attributes') or {}).get('source', ''))} |")
        L.append("")
    if view.get("dataflows"):
        L += ["## Data Flows", "", "| ID | Name | From | To | Assets | Crosses |", "|---|---|---|---|---|---|"]
        for f in view["dataflows"]:
            L.append(f"| `{f['id']}` | {md_escape(f.get('name'))} | `{f['source']}` | `{f['destination']}` | "
                     f"{', '.join(f'`{a}`' for a in f.get('assets') or [])} | {', '.join(f'`{z}`' for z in (f.get('attributes') or {}).get('crosses') or [])} |")
        L.append("")
        if (cfg.get("model") or {}).get("diagram", "mermaid") == "mermaid":
            L += ["```mermaid", mermaid(view), "```", ""]

    L += ["## Threats", ""]
    if threats:
        L += ["| ID | Threat | Category | Technique | Severity | Status | Mitigations | Mappings | Source |", "|---|---|---|---|---|---|---|---|---|"]
        for t in sorted(threats, key=lambda x: (-SEVERITY_ORDER.get(sev_of[x["id"]], 0), x["id"])):
            at = t.get("attributes") or {}
            sev = sev_of[t["id"]] + ("" if t["id"] in own_threats else " (baseline)")
            tm = [m["id"] for m in view.get("mitigations") or [] if t["id"] in ((m.get("attributes") or {}).get("threats") or [])]
            status = at.get("status", "open")
            if t["id"] in decisions:
                status = f"{decisions[t['id']].get('status')} (until {decisions[t['id']].get('expires')})"
            maps = "; ".join(f"{k}: {', '.join(v)}" for k, v in (at.get("mappings") or {}).items())
            L.append(f"| `{t['id']}` | {md_escape(t.get('name'))} | {', '.join(t.get('categories') or [])} | {at.get('technique', '')} | "
                     f"**{sev}** | {status} | {', '.join(f'`{m}`' for m in tm) or '—'} | {md_escape(maps)} | {md_escape(at.get('source', ''))} |")
    else:
        L.append("No threats recorded yet.")
    L.append("")
    dispositions = (view.get("threatspec") or {}).get("dispositions") or []
    if dispositions:
        L += ["### Techniques evaluated without findings", "", "| Technique | Disposition | Reason |", "|---|---|---|"]
        for d in dispositions:
            origin = " (baseline)" if d.get("inherited") else ""
            L.append(f"| {d.get('technique')} | {d.get('disposition')}{origin} | {md_escape(d.get('reason', ''))} |")
        L.append("")

    if view.get("mitigations"):
        L += ["## Mitigations", "", "| ID | Mitigation | Kind | Threats | Requirements | Touchpoints | Status |", "|---|---|---|---|---|---|---|"]
        for m in view["mitigations"]:
            at = m.get("attributes") or {}
            rs = sorted(set((at.get("requirements") or []) + [r["id"] for r in reqs if m["id"] in (r.get("mitigations") or [])]))
            L.append(f"| `{m['id']}` | {md_escape(m.get('name'))} | {at.get('kind', '')} | {', '.join(f'`{t}`' for t in at.get('threats') or [])} | "
                     f"{', '.join(rs)} | {', '.join(f'`{p}`' for p in at.get('touchpoints') or [])} | {at.get('status', '')} |")
        L.append("")

    L += ["## Security Requirements", ""]
    if reqs:
        for r in sorted(reqs, key=lambda x: x["id"]):
            rt = tasks_for_requirement(tasks, r)
            vs = ver.get(r["id"], [])
            latest = latest_verification({"verification": vs}).get(r["id"])
            state = "verified" if is_verified(latest) else (f"not verified (latest: {latest.get('verdict') or latest.get('result')})" if latest else "unverified")
            L.append(f"### {r['id']} ({r.get('priority', 'P2')}) — {state}")
            L.append("")
            L.append(r.get("statement", ""))
            L.append("")
            for ac in r.get("acceptance") or []:
                L.append(f"- **Given** {ac.get('given')}, **when** {ac.get('when')}, **then** {ac.get('then')}")
            L.append(f"- Mitigations: {', '.join(f'`{m}`' for m in r.get('mitigations') or [])}")
            task_labels = ", ".join(t["id"] + (" ✓" if t["done"] else "") for t in rt) or "— none —"
            L.append(f"- Tasks: {task_labels}")
            for v in vs:
                L.append(f"- Verification `{v.get('id')}`: {v.get('method')} → {v.get('result')} ({v.get('verdict', '')}) — `{v.get('evidence')}`")
            L.append("")
    else:
        L.append("No security requirements yet.")
        L.append("")

    if view.get("decisions"):
        L += ["## Risk Decisions", "", "| ID | Threat | Status | Owner | Expires | Rationale |", "|---|---|---|---|---|---|"]
        for d in view["decisions"]:
            L.append(f"| `{d['id']}` | `{d.get('threat')}` | {d.get('status')} | {d.get('owner')} | {d.get('expires')} | {md_escape(d.get('rationale'))} |")
        L.append("")
    return "\n".join(L)


def sr_block(model: Dict[str, Any]) -> str:
    reqs = sorted(model.get("requirements") or [], key=lambda r: r["id"])
    mits = index_by_id(model.get("mitigations"))
    L = [BEGIN_MARK, "### Security Requirements *(managed by ThreatSpec — edit threat-model.yaml)*", ""]
    if not reqs:
        L.append("- No security requirements derived yet. Run the ThreatSpec model command.")
    for r in reqs:
        L.append(f"- **{r['id']}** ({r.get('priority', 'P2')}): {r.get('statement', '')}")
        threats = sorted({t for m in r.get("mitigations") or [] for t in (mits.get(m, {}).get("attributes") or {}).get("threats") or []})
        if threats:
            L.append(f"  - Mitigates: {', '.join(f'`{t}`' for t in threats)} via {', '.join(f'`{m}`' for m in r.get('mitigations') or [])}")
        for ac in r.get("acceptance") or []:
            L.append(f"  - Given {ac.get('given')}, when {ac.get('when')}, then {ac.get('then')}")
    L.append(END_MARK)
    return "\n".join(L)


def upsert_sr_block(spec_path: Path, block: str) -> str:
    text = spec_path.read_text(encoding="utf-8")
    if BEGIN_MARK in text and END_MARK in text:
        start, end = text.index(BEGIN_MARK), text.index(END_MARK) + len(END_MARK)
        new = text[:start] + block + text[end:]
        action = "updated"
    else:
        anchor = re.search(r"^## Success Criteria.*$", text, re.M) or re.search(r"^## Assumptions.*$", text, re.M)
        if anchor:
            new = text[:anchor.start()] + block + "\n\n" + text[anchor.start():]
        else:
            new = text.rstrip("\n") + "\n\n" + block + "\n"
        action = "inserted"
    if new != text:
        spec_path.write_text(new, encoding="utf-8")
    return action


# --------------------------------------------------------------------------- converge

DEFAULT_TEST_DIRS = ["tests", "test", "spec", "__tests__", "fuzz", "benches"]


def test_dir_parts(cfg: Dict[str, Any]) -> List[Tuple[str, ...]]:
    """Configured test directories as path segments from the repository root (`backend/tests` → two segments)."""
    dirs = (cfg.get("verification") or {}).get("test_dirs") or DEFAULT_TEST_DIRS
    parts = (tuple(x for x in Path(str(d).replace("\\", "/")).parts if x not in ("", ".", "/")) for d in dirs)
    return [p for p in parts if p]


def under_test_dir(parts: Sequence[str], test_dirs: List[Tuple[str, ...]]) -> bool:
    """Whether a repository-relative path (as segments) lies inside one of the configured test directories."""
    return any(len(parts) > len(d) and tuple(parts[:len(d)]) == d for d in test_dirs)


# Colocated test files (`src/views/Panel.test.ts`, `pkg/auth_test.go`, `src/test_cli.py`), matched on the file name.
DEFAULT_TEST_PATTERNS = ["*.test.*", "*.spec.*", "*_test.*", "*_tests.*", "test_*.*", "*_spec.*", "*Test.*", "*Tests.*"]
IGNORE_PRAGMA_RE = re.compile(r"threatspec:\s*ignore", re.I)


def test_patterns(cfg: Dict[str, Any]) -> List[str]:
    pats = (cfg.get("verification") or {}).get("test_patterns")
    return DEFAULT_TEST_PATTERNS if pats is None else [str(x) for x in pats]


def is_test_path(parts: Sequence[str], test_dirs: List[Tuple[str, ...]], patterns: Sequence[str]) -> bool:
    """A test source: inside a configured test directory, or named like a colocated test file."""
    return under_test_dir(parts, test_dirs) or any(fnmatch.fnmatchcase(parts[-1], p) for p in patterns)


# ---- Rust: which code is test code, and which Cargo features gate it. A small lexer, not regexes over raw text:
# comments and literals are blanked first, `cfg` predicates are parsed (all/any/not), and an attribute covers exactly
# the item that follows it (to its matching brace), so `#[cfg(test)] use x;` at the top of a file covers one line.
RUST_RAW_STR_RE = re.compile(r'r(#*)"')
RUST_CHAR_RE = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}|.)|[^\\'\n])'")
RUST_CFG_ATTR_RE = re.compile(r"#(!?)\[\s*cfg\s*\(")
RUST_MOD_RE = re.compile(r"(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+(?:r#)?(\w+)\s*([{;])")


def rust_mask(src: str) -> str:
    """`src` with comments and string/char literals replaced by spaces (newlines kept, so offsets and lines stay true)."""
    out = list(src)
    n = len(src)

    def blank(a: int, b: int) -> None:
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "
    i = 0
    while i < n:
        c = src[i]
        if c == "/" and src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
        elif c == "/" and src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
        elif c == "r" and RUST_RAW_STR_RE.match(src, i) and not (i and (src[i - 1].isalnum() or src[i - 1] == "_")
                                                                  and src[i - 1] != "b"):
            m = RUST_RAW_STR_RE.match(src, i)
            end = src.find('"' + m.group(1), m.end())
            j = n if end < 0 else end + 1 + len(m.group(1))
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            j = min(j + 1, n)
        elif c == "'" and RUST_CHAR_RE.match(src, i):
            j = RUST_CHAR_RE.match(src, i).end()
        else:
            i += 1
            continue
        blank(i, j)
        i = j
    return "".join(out)


def _parse_cfg(s: str, i: int) -> Tuple[Any, int]:
    """One cfg predicate at s[i:]: ("id", name) | ("eq", name, value) | ("fn", name, [args])."""
    m = re.compile(r"\s*([A-Za-z_]\w*)\s*").match(s, i)
    if not m:
        raise ValueError("cfg predicate expected")
    name, i = m.group(1), m.end()
    if s.startswith("=", i):
        v = re.compile(r'=\s*"((?:[^"\\]|\\.)*)"\s*').match(s, i)
        if not v:
            raise ValueError("cfg value expected")
        return ("eq", name, v.group(1)), v.end()
    if s.startswith("(", i):
        args, i = [], i + 1
        while True:
            ws = re.compile(r"\s*").match(s, i)
            i = ws.end()
            if s.startswith(")", i):
                return ("fn", name, args), i + 1
            node, i = _parse_cfg(s, i)
            args.append(node)
            i = re.compile(r"\s*,?").match(s, i).end()
    return ("id", name), i


def _cfg_requires_test(n: Any) -> bool:
    if n[0] == "id":
        return n[1] == "test"
    if n[0] == "fn" and n[1] == "all":
        return any(_cfg_requires_test(a) for a in n[2])
    if n[0] == "fn" and n[1] == "any":
        return bool(n[2]) and all(_cfg_requires_test(a) for a in n[2])
    return False  # not(...) and anything else never requires the test build


def _cfg_required_features(n: Any) -> Set[str]:
    if n[0] == "eq":
        return {n[2]} if n[1] == "feature" else set()
    if n[0] == "fn" and n[1] == "all":
        return set().union(*(_cfg_required_features(a) for a in n[2]))
    if n[0] == "fn" and n[1] == "any" and n[2]:
        return set.intersection(*(_cfg_required_features(a) for a in n[2]))
    return set()


def _rust_close(mask: str, i: int, open_: str, close: str) -> int:
    """Offset just past the bracket matching mask[i] (end of text when unbalanced)."""
    depth = 0
    for j in range(i, len(mask)):
        if mask[j] == open_:
            depth += 1
        elif mask[j] == close:
            depth -= 1
            if not depth:
                return j + 1
    return len(mask)


def rust_cfg_items(src: str) -> List[Dict[str, Any]]:
    """Every `#[cfg(...)]`/`#![cfg(...)]` in a Rust source with the span it covers: {start, end, test, features, mod,
    inner}.
    An inner attribute covers the whole file; `mod` names an out-of-line module (`#[cfg(test)] mod tests;`)."""
    mask = rust_mask(src)
    out: List[Dict[str, Any]] = []
    for m in RUST_CFG_ATTR_RE.finditer(mask):
        try:
            node, i = _parse_cfg(src, m.end())
        except ValueError:
            continue
        close = re.compile(r"\s*,?\s*\)\s*\]").match(src, i)
        if not close:
            continue
        item = {"test": _cfg_requires_test(node), "features": sorted(_cfg_required_features(node)), "mod": None,
                "inner": bool(m.group(1))}
        if m.group(1):
            out.append({**item, "start": 0, "end": len(src)})
            continue
        i = close.end()
        while True:  # further attributes and whitespace before the item
            ws = re.compile(r"\s*").match(mask, i).end()
            if mask.startswith("#[", ws):
                i = _rust_close(mask, ws + 1, "[", "]")
                continue
            i = ws
            break
        mod = RUST_MOD_RE.match(mask, i)
        if mod and mod.group(2) == ";":
            out.append({**item, "start": m.start(), "end": mod.end(), "mod": mod.group(1)})
            continue
        brace, semi = mask.find("{", i), mask.find(";", i)
        if brace >= 0 and (semi < 0 or brace < semi):
            end = _rust_close(mask, brace, "{", "}")
        else:
            end = len(mask) if semi < 0 else semi + 1
        out.append({**item, "start": _rust_item_head(src, m.start()), "end": _rust_line_end(src, end)})
    return out


def _rust_line_end(src: str, i: int) -> int:
    """End of the line holding offset i: a marker after an item's closing brace (`fn t() {} // SR-001`) is its."""
    j = src.find("\n", i)
    return len(src) if j < 0 else j


def _rust_item_head(src: str, start: int) -> int:
    """Start of the comment and attribute lines directly above an attribute: `/// SR-001` over `#[cfg(...)]`
    documents the item, so it belongs to the item's span."""
    line_start = src.rfind("\n", 0, start) + 1
    while line_start > 0:
        prev = src.rfind("\n", 0, line_start - 1) + 1
        text = src[prev:line_start - 1].strip()
        if not (text.startswith("//") or text.startswith("#[")):
            break
        line_start = prev
    return line_start


class RustTests:
    """Test code in a repository's Rust sources, read lazily and cached: `#[cfg(test)]` items in a file, files that
    are test modules declared elsewhere (`#[cfg(test)] mod tests;` → src/tests.rs), and the Cargo features an
    evidence location is compiled under."""

    def __init__(self, repo: Path) -> None:
        self.repo = repo
        self._items: Dict[str, List[Dict[str, Any]]] = {}
        self._module: Dict[str, bool] = {}

    def items(self, rel: str) -> List[Dict[str, Any]]:
        if rel not in self._items:
            f = self.repo / rel
            try:
                src = f.read_text(encoding="utf-8", errors="ignore") if f.is_file() and f.stat().st_size <= 2_000_000 else ""
            except OSError:
                src = ""
            self._items[rel] = rust_cfg_items(src) if "cfg" in src else []
        return self._items[rel]

    def regions(self, rel: str) -> List[Tuple[int, int]]:
        """Spans of `rel` that only the test build compiles; [(0, end)] for a whole test module."""
        if self.is_test_module(rel):
            return [(0, sys.maxsize)]
        return [(it["start"], it["end"]) for it in self.items(rel) if it["test"]]

    def is_test_module(self, rel: str, depth: int = 0) -> bool:
        """`rel` is compiled only for tests: `#![cfg(test)]`, or its parent module declares it under cfg(test)
        (directly, or because the parent is itself a test module)."""
        if rel in self._module:
            return self._module[rel]
        self._module[rel] = False  # cycle guard
        f = Path(rel)
        result = False
        if any(it["test"] and it["inner"] for it in self.items(rel)):
            result = True
        elif f.name not in ("lib.rs", "main.rs") and depth < 8:
            name, d = (f.parent.name, f.parent.parent) if f.name == "mod.rs" else (f.stem, f.parent)
            for parent in (d / "lib.rs", d / "main.rs", d / "mod.rs", d.parent / f"{d.name}.rs"):
                prel = parent.as_posix()
                if prel == rel or not (self.repo / parent).is_file():
                    continue
                decl = [it for it in self.items(prel) if it["mod"] == name]
                if any(it["test"] for it in decl) or (self._declares(prel, name) and self.is_test_module(prel, depth + 1)):
                    result = True
                    break
        self._module[rel] = result
        return result

    def _declares(self, rel: str, name: str) -> bool:
        try:
            mask = rust_mask((self.repo / rel).read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            return False
        return any(m.group(1) == name and m.group(2) == ";" for m in RUST_MOD_RE.finditer(mask))

    def features(self, rel: str, offsets: Sequence[int]) -> List[str]:
        """Cargo features the code at `offsets` (marker positions) is compiled under: file-wide `#![cfg(feature)]`
        plus any `#[cfg(feature)]` item that encloses an offset. `cfg_attr` never gates code; `not(...)` never
        requires a feature."""
        feats: Set[str] = set()
        for it in self.items(rel):
            if not it["features"] or it["mod"]:
                continue
            if it["inner"] or any(it["start"] <= o < it["end"] for o in offsets):
                feats.update(it["features"])
        return sorted(feats)


def blank_spans(content: str, spans: Sequence[Tuple[int, int]], keep: bool) -> str:
    """`content` with the text inside `spans` (keep=False) or outside them (keep=True) replaced by spaces; newlines
    stay, so offsets and line numbers are unchanged."""
    inside = [False] * len(content)
    for a, b in spans:
        for k in range(max(a, 0), min(b, len(content))):
            inside[k] = True
    return "".join(c if c == "\n" or inside[k] == keep else " " for k, c in enumerate(content))


def test_sources(repo: Path, cfg: Dict[str, Any], rust_tests: Optional["RustTests"] = None) -> List[Tuple[str, str]]:
    """(path, searchable text) of every test source in the repository: files under `test_dirs` (whole file), colocated
    test files matching `test_patterns` (whole file), Rust test modules (`#[cfg(test)] mod tests;` → whole file), and
    the `#[cfg(test)]` items of any other Rust source. Read once per scan; the text outside a Rust test item is
    blanked so line numbers stay true."""
    rt = rust_tests or RustTests(repo)
    dirs = test_dir_parts(cfg)
    pats = test_patterns(cfg)
    out: List[Tuple[str, str]] = []
    seen: Set[str] = set()
    for f in evidence_files(repo, repo):
        rel = f.relative_to(repo).as_posix()
        if rel in seen:
            continue
        seen.add(rel)
        parts = tuple(rel.split("/"))
        if parts[0] in ("specs", ".specify") or any(x in EVIDENCE_SKIP_DIRS or x.startswith(".") for x in parts[:-1]):
            continue
        suffix = f.suffix.lower()
        in_dir = under_test_dir(parts, dirs)
        colocated = not in_dir and suffix in TEST_SOURCE_SUFFIXES and any(fnmatch.fnmatchcase(parts[-1], p) for p in pats)
        rust = not in_dir and not colocated and suffix == ".rs"
        if not (in_dir or colocated or rust) or suffix in EVIDENCE_SKIP_SUFFIXES:
            continue
        try:
            if not f.is_file() or f.stat().st_size > 2_000_000:
                continue
            content = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if rust and not rt.is_test_module(rel):
            spans = rt.regions(rel)
            if not spans:
                continue
            content = blank_spans(content, spans, keep=True)
        out.append((rel, content))
    return out


def cargo_required_features(repo: Path) -> Dict[str, List[str]]:
    """`[[test]]` targets with `required-features` in any Cargo.toml: test file path → features. Cargo skips them
    silently unless the features are enabled."""
    out: Dict[str, List[str]] = {}
    for f in evidence_files(repo, repo):
        if f.name != "Cargo.toml":
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for block in re.split(r"^\s*\[", text, flags=re.M):
            if not block.startswith("[test]]"):
                continue
            name = re.search(r'^\s*name\s*=\s*"([^"]+)"', block, re.M)
            path = re.search(r'^\s*path\s*=\s*"([^"]+)"', block, re.M)
            feats = re.search(r"^\s*required-features\s*=\s*\[([^\]]*)\]", block, re.M)
            if not feats or not (name or path):
                continue
            target = Path(os.path.normpath(f.parent / (path.group(1) if path else f"tests/{name.group(1)}.rs")))
            try:
                rel = target.relative_to(repo).as_posix()
            except ValueError:
                continue  # a test target outside the repository is never evidence here
            out[rel] = re.findall(r'"([^"]+)"', feats.group(1))
    return out


EVIDENCE_SKIP_DIRS = {"__pycache__", "node_modules", "dist", "build", "target", "vendor", "coverage"}
EVIDENCE_SKIP_SUFFIXES = {".pyc", ".pyo", ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".bin", ".so", ".dylib", ".dll",
                          ".zip", ".gz", ".tar", ".class", ".jar", ".wasm", ".lock"}


def _norm_name(s: str) -> str:
    """Case- and separator-insensitive form, so rag-assistant, RAG_Assistant and rag.assistant compare equal and
    a qualifier also works inside an identifier (test_rag_assistant_sr_001)."""
    return re.sub(r"[-_.]+", "_", s.lower()).strip("_")


def feature_slug(name: str) -> str:
    """Feature directory name without its numeric or timestamp prefix: 007-rag-assistant → rag-assistant."""
    return re.sub(r"^(?:\d+-)+", "", name) or name


def feature_dirs(repo: Path) -> List[str]:
    return sorted(feature_paths(repo))


def feature_alias_map(repo: Path, extra: Optional[str] = None) -> Dict[str, str]:
    """Normalised qualifier → feature directory. The full directory name always qualifies; the slug only while
    no other feature shares it (003-auth and 009-auth must be told apart by their full names)."""
    names = set(feature_dirs(repo)) | ({extra} if extra else set())
    slugs: Dict[str, List[str]] = {}
    for n in names:
        slugs.setdefault(_norm_name(feature_slug(n)), []).append(n)
    out = {a: ns[0] for a, ns in slugs.items() if len(ns) == 1}
    out.update({_norm_name(n): n for n in names})
    return out


def feature_marker(repo: Path, feature: str, rid: str) -> str:
    """The qualified marker converge prints: `<feature-dir>/SR-###`. The full name stays unique when a later
    feature shares the slug; the slug form (`rag-assistant/SR-001`) is still read while it is unique."""
    return f"{feature}/{rid}"


def resolve_qualifier(q: str, aliases: Dict[str, str]) -> Optional[str]:
    """Feature a marker qualifier names, or None. `q` may carry a prefix (test_rag_assistant in
    test_rag_assistant_sr_001); the longest alias it ends with wins. A qualifier naming no feature (docs in
    docs/SR-001) resolves to None and the marker counts as bare."""
    qn = _norm_name(q)
    best = None
    for a, feat in aliases.items():
        if (qn == a or qn.endswith("_" + a)) and (best is None or len(a) > len(best[0])):
            best = (a, feat)
    return best[1] if best else None


def requirement_index(repo: Path) -> Dict[str, List[str]]:
    """SR id → feature directories whose model defines it. SR ids are feature-local, so one number may belong to
    several features. Read once per scan; an unreadable sibling model is skipped, never fatal."""
    out: Dict[str, List[str]] = {}
    for name, d in feature_paths(repo).items():
        mp = d / MODEL_FILE
        if not mp.exists():
            continue
        try:
            reqs = (load_yaml(mp) or {}).get("requirements") or []
        except Exception:
            continue
        for r in reqs:
            if isinstance(r, dict) and r.get("id"):
                out.setdefault(str(r["id"]), []).append(name)
    return out


def features_defining(repo: Path, rid: str, exclude: Optional[Path] = None,
                      index: Optional[Dict[str, List[str]]] = None) -> List[str]:
    """Feature directories other than `exclude` whose model defines `rid`."""
    idx = index if index is not None else requirement_index(repo)
    return [n for n in idx.get(rid, []) if exclude is None or n != exclude.name]


def evidence_files(repo: Path, base: Path) -> Iterable[Path]:
    """Files under `base` worth searching for markers. In a git work tree: tracked and untracked files that no
    .gitignore excludes. Elsewhere: a walk that never descends into a skipped or hidden directory."""
    try:
        out = subprocess.run(["git", "-C", str(repo), "ls-files", "-z", "-co", "--exclude-standard", "--",
                              base.relative_to(repo).as_posix()], capture_output=True, timeout=60)
    except (OSError, ValueError, subprocess.SubprocessError):
        out = None
    if out is not None and out.returncode == 0:
        for rel in out.stdout.decode("utf-8", "surrogateescape").split("\0"):
            if rel:
                yield repo / rel
        return
    for root, dirs, files in os.walk(base):
        dirs[:] = sorted(d for d in dirs if d not in EVIDENCE_SKIP_DIRS and not d.startswith("."))
        for name in sorted(files):
            yield Path(root) / name


def specs_ignored(repo: Path) -> bool:
    """Whether git ignores specs/: planning ids then must not appear in tracked code. Tracked specs count as not
    ignored; `specs/`, `specs/*`, and `specs/**` patterns all count as ignored (the probe path catches the latter,
    which leave the directory itself unignored)."""
    if git(["ls-files", "--", "specs"], repo):
        return False
    try:
        # Exit 0 when at least one path is ignored (-q takes a single path only).
        return subprocess.run(["git", "-C", str(repo), "check-ignore", "--", "specs", "specs/threatspec-probe/spec.md"],
                              capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def evidence_markers(cfg: Dict[str, Any], repo: Optional[Path] = None) -> List[str]:
    """Configured markers; an empty list turns marker evidence off. Unset means `SR-`, or none when git ignores
    specs/ (a project that keeps its plans local keeps their ids out of its code)."""
    markers = (cfg.get("verification") or {}).get("evidence_markers")
    if markers is None:
        return [] if repo is not None and specs_ignored(repo) else ["SR-"]
    return [str(m) for m in markers if str(m).strip()]


# What may join two ids of one marker: `delivery/SR-001, SR-002`, `… SR-001 and SR-002`, `…_sr_001_and_sr_002`.
MARKER_JOIN_RE = re.compile(r"[\s,;&+|/_-]*(?:(?:and|or|und)[\s,;&+|/_-]*)?", re.I)


def marker_pattern(markers: List[str]) -> "re.Pattern[str]":
    """Any requirement id in a configured spelling (SR-001, SR_001, SR001, sr-001), optionally qualified by a
    feature name and '/' or '_': rag-assistant/SR-001, 007-rag-assistant/SR_001, test_rag_assistant_sr_001."""
    ids = "|".join(re.escape(m.rstrip("-_")) + r"[-_]?\d+(?!\d)" for m in markers)
    # The qualifier never contains an id itself, so `SR-001/SR-002` is two markers, not one qualified by `SR-001`.
    q = r"(?P<q>(?!(?:" + ids + r"))[A-Za-z0-9](?:(?!(?:" + ids + r"))[A-Za-z0-9._-])*?)"
    return re.compile(r"(?<![A-Za-z0-9])(?:" + q + r"[/_])?(?P<id>" + ids + ")", re.I)


def marker_owners(content: str, pat: "re.Pattern[str]", number: str, aliases: Dict[str, str],
                  definers: Optional[Set[str]] = None) -> Tuple[Set[str], bool, Optional[str]]:
    """Features the markers of requirement `number` in `content` name, whether a bare one remains, and the
    feature a bare one is inferred to belong to.

    A marker names a feature by its own qualifier, or by the qualifier of the id it is joined to
    (`delivery/SR-001 and SR-002`). A bare marker left over is inferred to belong to the file's feature when every
    qualified marker in the file names the same one, and that feature defines the id (`definers`, when given).
    An inference is a hint for the judge, never evidence by itself."""
    named: Set[str] = set()
    bare = False
    context: Set[str] = set()
    last_owner, last_end = None, -1
    for m in pat.finditer(content):
        owner = resolve_qualifier(m.group("q"), aliases) if m.group("q") else None
        if owner:
            context.add(owner)
        elif last_owner and last_end >= 0:
            gap = content[last_end:m.start("id")]
            if "\n" not in gap and len(gap) <= 16 and MARKER_JOIN_RE.fullmatch(gap):
                owner = last_owner
        last_owner, last_end = owner, m.end()
        if re.search(r"(\d+)$", m.group("id")).group(1) != number:
            continue
        if owner:
            named.add(owner)
        else:
            bare = True
    inferred = None
    if bare and len(context) == 1 and (definers is None or context <= definers):
        inferred = next(iter(context))
    return named, bare, inferred


TEST_SOURCE_SUFFIXES = {".py", ".rs", ".go", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".java", ".kt", ".kts", ".rb",
                        ".cs", ".fs", ".cpp", ".cc", ".c", ".h", ".swift", ".php", ".scala", ".ex", ".exs", ".sh",
                        ".feature", ".robot"}
PATH_TOKEN_RE = re.compile(r"(?<![\w/.-])((?:[\w.-]+/)+[\w.-]+\.\w+)(?:::[\w.\[\]-]+)?")


def named_evidence(repo: Path, req: Dict[str, Any], tasks: List[Dict[str, Any]], cfg: Dict[str, Any]) -> Dict[str, List[str]]:
    """Paths a feature names as a requirement's evidence: its `evidence:` list, and test paths in the text of
    the tasks linked to it (`tests/a_test.py`, backticked or not). Path → how it was named."""
    test_dirs = test_dir_parts(cfg)
    pats = test_patterns(cfg)
    rust = RustTests(repo)
    out: Dict[str, List[str]] = {}

    def testish(path: str) -> bool:
        parts = Path(path).parts
        if Path(path).suffix.lower() not in TEST_SOURCE_SUFFIXES:
            return False
        if is_test_path(parts, test_dirs, pats):
            return True
        return Path(path).suffix == ".rs" and bool(rust.regions(Path(path).as_posix()))

    def inside(path: str) -> bool:
        return ".." not in Path(path).parts and (repo / path).resolve().is_relative_to(repo.resolve())

    for e in req.get("evidence") or []:
        path = evidence_path(e)
        if inside(path):
            out.setdefault(path, []).append("requirement evidence")
    for t in tasks_for_requirement(tasks, req):
        for m in PATH_TOKEN_RE.finditer(t["text"].replace("\\", "/")):
            path = evidence_path(m.group(1))
            if inside(path) and testish(path):
                out.setdefault(path, []).append(f"task {t['id']}")
    return out


def find_evidence(repo: Path, rid: str, cfg: Dict[str, Any], touchpoints: List[str],
                  feature: Optional[str] = None, other_features: Sequence[str] = (),
                  named_paths: Optional[Dict[str, List[str]]] = None,
                  sources: Optional[List[Tuple[str, str]]] = None,
                  required_features: Optional[Dict[str, List[str]]] = None) -> Dict[str, Any]:
    """Test sources that mention `rid`. A qualified marker (`rag-assistant/SR-001`, `test_rag_assistant_sr_001`)
    counts only for the feature it names. A bare marker (`SR-001`) counts only while no other feature defines the
    same id; otherwise the file is listed under `ambiguous_test_files` and is not evidence until it is qualified."""
    markers = evidence_markers(cfg, repo)
    hits: List[str] = []
    inferred_hits: List[Dict[str, Any]] = []
    ambiguous: List[Dict[str, Any]] = []
    foreign: List[Dict[str, Any]] = []
    number = rid.split("-", 1)[1]
    aliases = feature_alias_map(repo, feature)
    pat = marker_pattern(markers)
    definers = ({feature} if feature else set()) | set(other_features)
    if markers and sources is None:
        sources = test_sources(repo, cfg)
    texts = dict(sources or [])
    for rel, content in (sources or []) if markers else []:
        named, bare, inferred = marker_owners(content, pat, number, aliases, definers)
        if feature and feature in named:
            hits.append(rel)
        elif inferred and other_features:
            # Every qualified marker in the file names one feature: its bare id is that feature's, probably.
            (inferred_hits if inferred == feature else foreign).append(
                {"path": rel, "inferred_from": "file context"} if inferred == feature
                else {"path": rel, "features": [inferred]})
        elif bare and other_features:
            ambiguous.append({"path": rel, "also_defined_in": list(other_features)})
        elif bare:
            hits.append(rel)
        elif named:
            foreign.append({"path": rel, "features": sorted(named)})
    # A path the feature itself names counts for it, unless its markers name only another feature.
    named_paths = named_paths or {}
    present = {p for p in named_paths if (repo / p).is_file()}
    present -= {a["path"] for a in foreign}
    hits = sorted(set(hits) | present)
    ambiguous = [a for a in ambiguous if a["path"] not in present]
    inferred_hits = [a for a in inferred_hits if a["path"] not in present]
    tp = [{"path": t, "exists": (repo / t).exists()} for t in touchpoints]
    required_features = required_features if required_features is not None else cargo_required_features(repo)
    gated = []
    rust = RustTests(repo)
    for rel in hits:
        feats = set(required_features.get(rel, []))
        if rel.endswith(".rs"):
            text = texts.get(rel)
            if text is None and (repo / rel).is_file():
                text = (repo / rel).read_text(encoding="utf-8", errors="ignore")
            # Gating counts where this requirement's markers are; a file named without markers: file-wide gates only.
            offsets = [m.start() for m in pat.finditer(text or "")
                       if re.search(r"(\d+)$", m.group("id")).group(1) == number] if markers else []
            feats |= set(rust.features(rel, offsets))
        feats = sorted(feats)
        if feats:
            gated.append({"path": rel, "features": feats})
    out = {"test_files": hits, "ambiguous_test_files": sorted(ambiguous, key=lambda a: a["path"]),
           "other_feature_test_files": sorted(foreign, key=lambda a: a["path"]),
           "inferred_test_files": sorted(inferred_hits, key=lambda a: a["path"]), "touchpoints": tp,
           "named": [{"path": p, "by": by, "exists": p in present} for p, by in sorted(named_paths.items())],
           "feature_gated": gated}
    if feature:
        out["marker"] = feature_marker(repo, feature, rid) if markers else None
    return out


DOC_SUFFIXES = {".md", ".markdown", ".rst", ".txt", ".adoc"}


def bare_shared_ids(paths: Paths, cfg: Dict[str, Any], rids: List[str]) -> List[Finding]:
    """C14: a bare SR id in non-test source while several features define it. Scanned only when this feature has
    such an id; tests, docs, specs/, and .specify/ are skipped."""
    if not paths.feature:
        return []
    index = requirement_index(paths.repo)
    shared = {r: [f for f in index.get(r, []) if f != paths.feature.name] for r in rids}
    shared = {r: others for r, others in shared.items() if others}
    if not shared:
        return []
    test_dirs = test_dir_parts(cfg)
    test_names = {d[0] for d in test_dirs if len(d) == 1}  # a single name also matches nested (`crates/x/tests`)
    pats = test_patterns(cfg)
    aliases = feature_alias_map(paths.repo, paths.feature.name)
    pat = marker_pattern(["SR-"])
    rust = RustTests(paths.repo)
    out: List[Finding] = []
    for f in evidence_files(paths.repo, paths.repo):
        rel = f.relative_to(paths.repo)
        parts = rel.parts
        if (parts[0] in ("specs", ".specify") or any(p in test_names for p in parts[:-1])
                or is_test_path(parts, test_dirs, pats)
                or any(p in EVIDENCE_SKIP_DIRS or p.startswith(".") for p in parts[:-1])
                or f.suffix.lower() in DOC_SUFFIXES | EVIDENCE_SKIP_SUFFIXES or not f.is_file()
                or f.stat().st_size > 1_000_000):
            continue
        try:
            content = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if not re.search(r"sr[-_]?\d", content, re.I):
            continue
        if f.suffix == ".rs":
            if rust.is_test_module(rel.as_posix()):
                continue
            content = blank_spans(content, rust.regions(rel.as_posix()), keep=False)  # #[cfg(test)] items are test code
        # `threatspec: ignore` on a line exempts it (an example id in a comment, a fixture string)
        content = "\n".join("" if IGNORE_PRAGMA_RE.search(line) else line for line in content.split("\n"))
        hits = []
        for rid, others in sorted(shared.items()):
            _, bare, _ = marker_owners(content, pat, rid.split("-", 1)[1], aliases, {paths.feature.name, *others})
            if bare:
                number = rid.split("-", 1)[1]
                m = next((x for x in pat.finditer(content) if re.search(r"(\d+)$", x.group("id")).group(1) == number
                          and not (x.group("q") and resolve_qualifier(x.group("q"), aliases))), None)
                line = content.count("\n", 0, m.start("id")) + 1 if m else 1
                hits.append((rid, others, line))
        if hits:
            first = min(h[2] for h in hits)
            ids = ", ".join(h[0] for h in hits)
            others = sorted({o for h in hits for o in h[1]})
            out.append(Finding("C14", "low", f"{rel.as_posix()}#L{first}",
                               f"Bare {ids} in {rel.as_posix()}:{first}; also defined by {', '.join(others)}",
                               f"Qualify it as `{feature_marker(paths.repo, paths.feature.name, hits[0][0])}`; if the "
                               "line only mentions an id (an example, a fixture string), add `threatspec: ignore` to it"))
    return out


def converge_scan(paths: Paths, cfg: Dict[str, Any]) -> Dict[str, Any]:
    if not paths.model or not paths.model.exists():
        raise SystemExit("threatspec: threat-model.yaml not found; run the model command first")
    model = load_model(paths.model)
    view = merged_view(model, load_baseline(model, paths.model))
    tasks = parse_tasks(paths.tasks)
    mits = index_by_id(view.get("mitigations"))
    ver: Dict[str, List[Dict[str, Any]]] = {}
    for v in view.get("verification") or []:
        ver.setdefault(v.get("requirement"), []).append(v)
    items = []
    sr_index = requirement_index(paths.repo)
    state = worktree_state(paths.repo)
    sources = test_sources(paths.repo, cfg) if evidence_markers(cfg, paths.repo) else []
    required = cargo_required_features(paths.repo)
    for r in sorted(model.get("requirements") or [], key=lambda x: x["id"]):
        touch = sorted({t for m in r.get("mitigations") or [] for t in (mits.get(m, {}).get("attributes") or {}).get("touchpoints") or []})
        rt = tasks_for_requirement(tasks, r)
        items.append({
            "id": r["id"], "statement": r.get("statement"), "priority": r.get("priority", "P2"),
            "method": r.get("method") or "test",
            "records": records_for(paths, r["id"], state),
            "acceptance": r.get("acceptance") or [], "mitigations": r.get("mitigations") or [],
            "tasks": [{"id": t["id"], "done": t["done"], "text": t["text"]} for t in rt],
            "all_tasks_done": bool(rt) and all(t["done"] for t in rt),
            "existing_verification": ver.get(r["id"], []),
            "evidence": find_evidence(paths.repo, r["id"], cfg, touch,
                                      feature=paths.feature.name if paths.feature else None,
                                      other_features=features_defining(paths.repo, r["id"], exclude=paths.feature,
                                                                       index=sr_index),
                                      named_paths=named_evidence(paths.repo, r, tasks, cfg),
                                      sources=sources, required_features=required),
        })
    findings, metrics = run_checks(paths, cfg)
    notes = []
    gated = sorted({f for it in items for g in it["evidence"]["feature_gated"] for f in g["features"]})
    command = str((cfg.get("verification") or {}).get("test_command") or "")
    if gated and not re.search(r"--all-features|--features|(?<!\S)-F(?!\S)", command):
        notes.append(f"evidence is gated on Cargo feature(s) {', '.join(gated)}: `cargo test` without --all-features "
                     "(or --features) skips those tests silently; run them with the features enabled before judging "
                     + ("(verification.test_command does not enable them)" if command else "them"))
    return {
        "feature": paths.feature.name if paths.feature else None,
        "commit": state["commit"],
        "worktree": {"state": "modified" if state["dirty"] else "clean", "digest": state["digest"],
                     "changed": state["changed"][:MAX_LISTED_CHANGES], "changed_total": len(state["changed"])},
        "requirements": items,
        "open_threats": [t["id"] for t in model.get("threats") or [] if (t.get("attributes") or {}).get("status") == "open"],
        "decisions": model.get("decisions") or [],
        "check_findings": [f.as_dict() for f in findings],
        "metrics": metrics, "notes": notes,
        "evidence_markers": evidence_markers(cfg, paths.repo),
        "config": {"verification": cfg.get("verification") or {}, "enforcement": cfg.get("enforcement", "warn"),
                   "config_file": str(paths.repo / ".specify" / "extensions" / "threatspec" / "threatspec-config.yml")},
        "verdict_schema": {"requirement": "SR-###",
                           "verdict": "verified | pending-ci | implemented-unverified | partial | missing",
                           "method": "test | review | scan | ci | manual | evidence",
                           "evidence": "path::test, or a security/records/ file for scan and ci",
                           "result": "pass | fail | partial | inconclusive | pending", "justification": "one sentence"},
    }


# --------------------------------------------------------------------------- records

RECORDS_DIR = "records"
MAX_RECORD_OUTPUT = 200_000


def _tail(text: str, limit: int) -> Tuple[str, bool]:
    return (text, False) if len(text) <= limit else (text[-limit:], True)


def _option_value(argv: Sequence[str], *names: str) -> Optional[str]:
    for i, a in enumerate(argv):
        for n in names:
            if a == n and i + 1 < len(argv):
                return argv[i + 1]
            if a.startswith(n + "="):
                return a.split("=", 1)[1]
    return None


def adapt_cargo_mutants(cwd: Path, argv: Sequence[str], exit_code: int, stdout: str, stderr: str,
                        started: float = 0.0) -> Dict[str, Any]:
    """Summarise `mutants.out/outcomes.json`. cargo-mutants exits 0 when every mutant is caught, 2 when some are
    missed, 3 on timeouts (also when some were missed), 4 when the baseline fails. Fails closed: no outcomes
    written by this run (missing, unreadable, or older than the run, as after `--list`) is not a pass."""
    base = cwd / (_option_value(argv, "--dir", "-d") or ".")
    out_dir = _option_value(argv, "--output", "-o")
    path = (base / out_dir if out_dir else base) / "mutants.out" / "outcomes.json"
    summary: Dict[str, Any] = {"outcomes_file": str(path.relative_to(cwd)) if path.is_relative_to(cwd) else str(path)}
    try:
        if path.stat().st_mtime < started:
            raise ValueError("stale")
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        summary["error"] = ("outcomes.json predates this run" if str(exc) == "stale"
                            else f"cannot read outcomes.json ({exc.__class__.__name__})")
        return {"passed": False, "summary": summary}
    for k in ("total_mutants", "caught", "missed", "timeout", "unviable"):
        if isinstance(data.get(k), int):
            summary[k] = data[k]
    missed = []
    for o in data.get("outcomes") or []:
        sc = o.get("scenario")
        if o.get("summary") == "MissedMutant" and isinstance(sc, dict) and isinstance(sc.get("Mutant"), dict):
            m = sc["Mutant"]
            line = ((m.get("span") or {}).get("start") or {}).get("line", m.get("line"))
            fn = (m.get("function") or {}).get("function_name") if isinstance(m.get("function"), dict) else m.get("function")
            missed.append(f"{m.get('file')}:{line} {fn or ''} → {m.get('replacement', '')}".strip())
        if sc == "Baseline" and o.get("summary") != "Success":
            summary["baseline"] = o.get("summary")
    if missed:
        summary["missed_mutants"] = missed[:50]
    passed = exit_code == 0 and not summary.get("missed") and not summary.get("timeout") and "baseline" not in summary
    return {"passed": passed, "summary": summary}


def adapt_cargo_deny(cwd: Path, argv: Sequence[str], exit_code: int, stdout: str, stderr: str,
                     started: float = 0.0) -> Dict[str, Any]:
    """Summarise `cargo deny --format json check`: one JSON object per stderr line; the exit code is a bitmask of
    the checks with errors (advisories 1, bans 2, licenses 4, sources 8)."""
    advisories, codes, counts = set(), {}, {}
    seen_json = False
    for line in stderr.splitlines():
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        seen_json = True
        fields = obj.get("fields") or {}
        if obj.get("type") == "diagnostic":
            sev = fields.get("severity")
            counts[sev] = counts.get(sev, 0) + 1
            if fields.get("code"):
                codes[fields["code"]] = codes.get(fields["code"], 0) + 1
            if isinstance(fields.get("advisory"), dict) and fields["advisory"].get("id"):
                advisories.add(fields["advisory"]["id"])
        elif obj.get("type") == "summary":
            counts["summary"] = fields
    summary: Dict[str, Any] = {"failed_checks": [n for bit, n in ((1, "advisories"), (2, "bans"), (4, "licenses"),
                                                                  (8, "sources")) if exit_code > 0 and exit_code & bit]}
    if seen_json:
        summary.update({"advisories": sorted(advisories), "codes": codes, "diagnostics": counts})
    else:
        summary["note"] = "no JSON diagnostics; run `cargo deny --format json check` for advisory ids"
    return {"passed": exit_code == 0, "summary": summary}


ADAPTERS = {"cargo-mutants": adapt_cargo_mutants, "cargo-deny": adapt_cargo_deny}


def pick_adapter(name: str, argv: Sequence[str]) -> Optional[str]:
    if name != "auto":
        return None if name == "none" else name
    words = {a.lower() for a in argv}
    if "mutants" in words or any(a.endswith("cargo-mutants") for a in words):
        return "cargo-mutants"
    if "deny" in words or any(a.endswith("cargo-deny") for a in words):
        return "cargo-deny"
    return None


def read_record(repo: Path, rel: str, records_dir: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """A record file, only if it lies in `records_dir` (this feature's `security/records/`)."""
    p = (repo / rel).resolve()
    if records_dir is not None and not p.is_relative_to(records_dir.resolve()):
        return None
    if p.suffix != ".json" or not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def record_current(rec: Dict[str, Any], state: Dict[str, Any]) -> bool:
    """Whether a record proves something about the code as it is now: taken at HEAD on the same tree (both clean,
    or both modified with the same digest). A CI record proves a pushed commit, so it is current only while both
    it and the working tree are clean."""
    if not state.get("commit") or rec.get("commit") != state["commit"]:
        return False
    if rec.get("kind") == "ci":
        return not rec.get("dirty") and not state.get("dirty")
    if not rec.get("dirty") and not state.get("dirty"):
        return True
    return bool(rec.get("dirty") and state.get("dirty") and rec.get("worktree_digest") == state.get("digest"))


def records_for(paths: Paths, rid: str, state: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Recorded runs for a requirement, newest first, with whether each still describes the working tree."""
    if not paths.security or not (paths.security / RECORDS_DIR).is_dir():
        return []
    state = state if state is not None else worktree_state(paths.repo)
    out = []
    for f in sorted((paths.security / RECORDS_DIR).glob(f"{rid}-*.json"), reverse=True):
        rel = f.relative_to(paths.repo).as_posix()
        rec = read_record(paths.repo, rel, paths.security / RECORDS_DIR) or {}
        if rec.get("requirement") != rid:
            continue
        out.append({"path": rel, "kind": rec.get("kind"), "passed": rec.get("passed"), "exit_code": rec.get("exit_code"),
                    "commit": rec.get("commit"), "dirty": bool(rec.get("dirty")), "current": record_current(rec, state),
                    "recorded_at": rec.get("recorded_at"), "command": rec.get("command"), "ci_url": rec.get("ci_url"),
                    "adapter": rec.get("adapter"), "summary": rec.get("summary")})
    return out


def run_record(paths: Paths, rid: str, argv: Sequence[str], adapter: str = "auto", ci_url: Optional[str] = None,
               result: Optional[str] = None, keep_output: bool = True, timeout: Optional[float] = None) -> Tuple[Path, Dict[str, Any]]:
    """Run `argv` once in the repository root (or record a CI run) and store the outcome as evidence."""
    if not argv and not ci_url:
        raise SystemExit("threatspec: record needs a command after `--`, or --ci-url")
    if ci_url and not argv and result not in ("pass", "fail"):
        raise SystemExit("threatspec: a CI record needs --result pass|fail (what the run at --ci-url concluded)")
    stamp = now_iso()
    state = worktree_state(paths.repo)
    rec: Dict[str, Any] = {"requirement": rid, "kind": "command" if argv else "ci", "recorded_at": stamp,
                           "commit": state["commit"], "dirty": state["dirty"]}
    if state["dirty"]:
        rec["worktree_digest"] = state["digest"]
        rec["changed"] = state["changed"][:MAX_LISTED_CHANGES]
        rec["changed_total"] = len(state["changed"])
    if ci_url:
        rec["ci_url"] = ci_url
    if argv:
        start = _dt.datetime.now(_dt.timezone.utc)
        started = start.timestamp() - 1  # filesystem mtime granularity
        try:
            proc = subprocess.run(list(argv), cwd=str(paths.repo), capture_output=True, text=True,
                                  errors="replace", timeout=timeout)
            code, so, se = proc.returncode, proc.stdout, proc.stderr
        except FileNotFoundError:
            raise SystemExit(f"threatspec: command not found: {argv[0]}") from None
        except subprocess.TimeoutExpired as exc:
            def text(b: Any) -> str:
                return b.decode(errors="replace") if isinstance(b, bytes) else (b or "")
            code, so, se = 124, text(exc.stdout), text(exc.stderr) + f"\n[threatspec: timed out after {timeout}s]"
        rec.update({"command": list(argv), "exit_code": code,
                    "duration_s": round((_dt.datetime.now(_dt.timezone.utc) - start).total_seconds(), 3)})
        name = pick_adapter(adapter, argv)
        if name and name not in ADAPTERS:
            raise SystemExit(f"threatspec: unknown adapter {name} (available: {', '.join(ADAPTERS)}, none, auto)")
        verdict = ADAPTERS[name](paths.repo, argv, code, so, se, started) if name else {"passed": code == 0, "summary": {}}
        rec.update({"adapter": name, "passed": bool(verdict["passed"]) and (result != "fail"), "summary": verdict["summary"]})
        if keep_output:
            rec["stdout"], rec["stdout_truncated"] = _tail(so, MAX_RECORD_OUTPUT)
            rec["stderr"], rec["stderr_truncated"] = _tail(se, MAX_RECORD_OUTPUT)
    else:
        rec["passed"] = result == "pass"
    out = paths.security / RECORDS_DIR / f"{rid}-{stamp.replace(':', '').replace('-', '')}.json"
    n = 2
    while out.exists():
        out = out.with_name(f"{rid}-{stamp.replace(':', '').replace('-', '')}-{n}.json")
        n += 1
    write_text(out, json.dumps(rec, indent=2) + "\n")
    return out, rec


def open_convergence_tasks(tasks_text: str) -> Dict[str, List[str]]:
    """Unchecked tasks inside any '## Phase N: Security Convergence' section, keyed by SR id and threat id."""
    reqs: List[str] = []
    threats: List[str] = []
    in_section = False
    for line in tasks_text.splitlines():
        if line.startswith("## "):
            in_section = "Security Convergence" in line
            continue
        if not in_section:
            continue
        m = TASK_RE.match(line)
        if not m or m.group(1).lower() == "x":
            continue
        rest = m.group(3)
        reqs += [sr for group in SR_TAG_RE.findall(rest) for sr in SR_RE.findall(group)]
        threats += re.findall(r"`(threat\.[a-z0-9.-]+)`", rest)
    return {"requirements": sorted(set(reqs)), "threats": sorted(set(threats))}


def next_phase_number(tasks_text: str) -> int:
    nums = [int(n) for n in re.findall(r"^## Phase (\d+)", tasks_text, re.M)]
    return (max(nums) + 1) if nums else 1


def next_task_id(tasks: List[Dict[str, Any]], tasks_text: str) -> int:
    """Next free task number; suffixed ids such as T006a count by their digits."""
    ids = [int(TASK_NUM_RE.match(t["id"]).group(1)) for t in tasks] + [int(n) for n in TASK_NUM_RE.findall(tasks_text)]
    return (max(ids) + 1) if ids else 1


VERDICT_KEYS = {"requirement", "verdict", "method", "evidence", "result", "justification"}
VERDICTS = ("verified", "pending-ci", "implemented-unverified", "partial", "missing")
RESULT_FOR_VERDICT = {"verified": "pass", "pending-ci": "pending", "implemented-unverified": "inconclusive",
                      "partial": "partial", "missing": "fail"}


def check_record_verdict(paths: Paths, rid: str, need: str, verdict: str, evidence: str, state: Dict[str, Any]) -> None:
    """A `scan` or `ci` requirement is decided by a record under this feature's security/records/. Refuses with
    the reason the cited record does not qualify."""
    cited = evidence_path(evidence)
    rec = read_record(paths.repo, cited, paths.security / RECORDS_DIR)
    record_cmd = f"`threatspec.sh record --requirement {rid} -- <command>`"
    ci_cmd = f"`threatspec.sh record --requirement {rid} --ci-url <run-url> --result pass`"
    head = f"threatspec: {rid} (method: {need}) cannot be '{verdict}' by {cited}: "
    if rec is None:
        where = paths.security.relative_to(paths.repo).as_posix() + "/" + RECORDS_DIR + "/"
        raise SystemExit(head + f"it is not a record file under {where}; run "
                         + (ci_cmd if need == "ci" and verdict == "verified" else record_cmd) + " and cite the file")
    if rec.get("requirement") != rid:
        raise SystemExit(head + f"the record is for {rec.get('requirement')}")
    if not rec.get("passed"):
        raise SystemExit(head + "the recorded run failed" + (f" (exit {rec['exit_code']})" if "exit_code" in rec else ""))
    if need == "ci" and verdict == "verified" and (rec.get("kind") != "ci" or not rec.get("ci_url")):
        raise SystemExit(head + "it is a command record (kind: command); method: ci needs a CI record (" + ci_cmd
                         + "). Before the first push, judge it 'pending-ci' with this record, or change the "
                         "requirement's method to scan if a local run is the proof you want")
    if verdict == "pending-ci" and rec.get("kind") != "command":
        raise SystemExit(head + "'pending-ci' cites a passing command record of the CI command; a CI record "
                         "already proves the requirement: judge it 'verified'")
    if not record_current(rec, state):
        why = ("it was taken on a modified tree that differs from the current one" if rec.get("dirty")
               and rec.get("commit") == state.get("commit") else
               f"it was taken at {rec.get('commit')}{' on a modified tree' if rec.get('dirty') else ''}, the tree is "
               f"now {describe_worktree(state).replace('`', '')}")
        print(f"note: {rid}'s record is not current: {why}; re-record it before relying on it", file=sys.stderr)


POINTER_NAME_RE = re.compile(r"::([\w.$-]+?)(?:\[.*\])?(?:\(\))?\s*$")
POINTER_LINE_RE = re.compile(r"(?::|#L)(\d+)(?:-L?\d+)?\s*$")


def check_evidence_pointer(repo: Path, rid: str, pointer: str) -> Optional[str]:
    """The file a positive verdict cites must exist in the repository, a `::name` pointer must name something in
    it, and a `:line` pointer must lie inside it. Returns the file's SHA-256, recorded beside the verdict."""
    rel = evidence_path(pointer)
    if not rel or rel == "none":
        raise SystemExit(f"threatspec: {rid}: evidence '{pointer}' names no file")
    f = (repo / rel).resolve()
    if not f.is_relative_to(repo.resolve()):
        raise SystemExit(f"threatspec: {rid}: evidence {rel} lies outside the repository")
    if not f.is_file():
        raise SystemExit(f"threatspec: {rid}: evidence {rel} does not exist (cite path::test_name or path:line of a file "
                         "in the repository)")
    data = f.read_bytes()
    text = data.decode("utf-8", errors="ignore")
    m = POINTER_NAME_RE.search(pointer)
    if m and not rel.endswith(".json"):
        name = m.group(1).split("::")[-1].split(".")[-1]
        if name and not re.search(r"(?<![\w])" + re.escape(name) + r"(?![\w])", text):
            raise SystemExit(f"threatspec: {rid}: evidence {pointer} names '{name}', which does not occur in {rel}")
    line = POINTER_LINE_RE.search(pointer) if not m else None
    if line and int(line.group(1)) > text.count("\n") + 1:
        raise SystemExit(f"threatspec: {rid}: evidence {pointer} points past the end of {rel} "
                         f"({text.count(chr(10)) + 1} lines)")
    return hashlib.sha256(data).hexdigest()


def latest_verification(model: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Most recent verification entry per requirement (by verified_at, then file order)."""
    latest: Dict[str, Dict[str, Any]] = {}
    for v in model.get("verification") or []:
        rid = v.get("requirement")
        if rid and (rid not in latest or str(v.get("verified_at", "")) >= str(latest[rid].get("verified_at", ""))):
            latest[rid] = v
    return latest


def is_verified(entry: Optional[Dict[str, Any]]) -> bool:
    """Whether a verification entry passes. An explicit `verdict` decides; `result: pass` counts only in older
    entries that carry no verdict."""
    if not entry:
        return False
    if entry.get("verdict"):
        return entry["verdict"] == "verified"
    return entry.get("result") == "pass"


def evidence_path(pointer: Any) -> str:
    """File part of an evidence pointer: tests/a.py::test_x, tests/a.py:12, ./tests/a.py#L12 → tests/a.py."""
    p = re.split(r"::|#|:(?=\d)", str(pointer or "").strip(), maxsplit=1)[0].strip().replace("\\", "/")
    return p[2:] if p.startswith("./") else p


def source_drift(paths: Paths, model: Dict[str, Any]) -> List[Dict[str, Any]]:
    """spec.md/plan.md that changed since the model recorded them, with the changed sections and what to do."""
    records = recorded_sources(model)
    out = []
    for src in sources_for(paths):
        rec = records.get(src["path"]) or {}
        if rec.get("sha256") == src["sha256"]:
            continue
        if not rec.get("sha256"):
            out.append({"path": src["path"], "sections": None, "never_hashed": True,
                        "advice": "never hashed: re-run the model command, or `threatspec.sh rehash` if the model "
                                  "already accounts for it"})
            continue
        changes = section_changes(rec, src)
        out.append({"path": src["path"], "sections": changes, "never_hashed": False,
                    "advice": drift_advice(src["path"], changes, feature_label(paths.repo, paths.feature))})
    return out


def converge_apply(paths: Paths, cfg: Dict[str, Any], verdicts_path: Path, commit: Optional[str],
                   only: Optional[List[str]] = None) -> Dict[str, Any]:
    model = load_model(paths.model)
    verdicts_raw = load_yaml(verdicts_path)
    verdicts = verdicts_raw.get("verdicts") if isinstance(verdicts_raw, dict) else verdicts_raw
    if not isinstance(verdicts, list):
        raise SystemExit("threatspec: verdicts file must be a list or {verdicts: [...]}")
    reqs = index_by_id(model.get("requirements"))
    if only:
        unknown = [r for r in only if r not in reqs]
        if unknown:
            raise SystemExit(f"threatspec: --only names unknown requirement(s): {', '.join(unknown)}")
        outside = [v.get("requirement") for v in verdicts if v.get("requirement") not in only]
        if outside:
            raise SystemExit(f"threatspec: verdicts outside --only scope: {', '.join(outside)}")
    previous = latest_verification(model)
    state = worktree_state(paths.repo)
    commit = commit or state["commit"] or "unknown"
    stamp = now_iso()
    existing_ids = {v.get("id") for v in model.get("verification") or []}
    results: Dict[str, Dict[str, Any]] = {}
    for v in verdicts:
        if not isinstance(v, dict):
            raise SystemExit(f"threatspec: verdict {v!r} is not a mapping")
        extra = sorted(set(v) - VERDICT_KEYS)
        if extra:
            raise SystemExit(f"threatspec: verdict for {v.get('requirement')} has unknown key(s) {', '.join(extra)} "
                             f"(allowed: {', '.join(sorted(VERDICT_KEYS))}); an unquoted ': ' or ',' in free text "
                             "splits it, so quote the justification")
        rid = v.get("requirement")
        if rid not in reqs:
            raise SystemExit(f"threatspec: verdict references unknown requirement {rid}")
        verdict = v.get("verdict")
        if verdict not in VERDICTS:
            raise SystemExit(f"threatspec: invalid verdict '{verdict}' for {rid} (one of: {', '.join(VERDICTS)})")
        need = reqs[rid].get("method") or "test"
        if verdict == "pending-ci" and need != "ci":
            raise SystemExit(f"threatspec: {rid}: 'pending-ci' is only for a requirement with method: ci (this one is "
                             f"{need})")
        if v.get("result") and (v["result"] == "pass") != (verdict == "verified"):
            raise SystemExit(f"threatspec: {rid}: result '{v['result']}' contradicts verdict '{verdict}' "
                             "(only a verified requirement passes; omit `result` to derive it)")
        if v.get("result") and (v["result"] == "pending") != (verdict == "pending-ci"):
            raise SystemExit(f"threatspec: {rid}: result '{v['result']}' contradicts verdict '{verdict}' "
                             "(result 'pending' belongs to verdict 'pending-ci' and only to it; omit `result` to derive it)")
        if verdict in ("verified", "pending-ci") and not v.get("evidence"):
            raise SystemExit(f"threatspec: {rid} cannot be '{verdict}' without an evidence pointer")
        evidence_digest = None
        if verdict in ("verified", "pending-ci"):
            if need in ("scan", "ci") and paths.security:
                check_record_verdict(paths, rid, need, verdict, str(v.get("evidence")), state)
        if verdict == "verified" and paths.feature is not None:
            cited = evidence_path(v.get("evidence"))
            ev = find_evidence(paths.repo, rid, cfg, [], feature=paths.feature.name,
                               other_features=features_defining(paths.repo, rid, exclude=paths.feature),
                               named_paths=named_evidence(paths.repo, reqs[rid], parse_tasks(paths.tasks), cfg))
            clash = next((a for a in ev["ambiguous_test_files"] if a["path"] == cited), None)
            if clash:
                raise SystemExit(f"threatspec: {rid} cannot be 'verified' by {cited}: its bare {rid} marker is also "
                                 f"defined in {', '.join(clash['also_defined_in'])}; qualify it as {ev['marker']}")
            foreign = next((a for a in ev["other_feature_test_files"] if a["path"] == cited), None)
            if foreign:
                raise SystemExit(f"threatspec: {rid} cannot be 'verified' by {cited}: it is marked for "
                                 f"{', '.join(foreign['features'])}, not {paths.feature.name}")
        if verdict in ("verified", "pending-ci"):
            evidence_digest = check_evidence_pointer(paths.repo, rid, str(v.get("evidence")))
        n = 1
        vid = f"verification.{rid.lower()}.{stamp[:10]}"
        while vid in existing_ids:
            n += 1
            vid = f"verification.{rid.lower()}.{stamp[:10]}-{n}"
        existing_ids.add(vid)
        entry = {
            "id": vid, "requirement": rid, "method": v.get("method", "evidence"),
            "evidence": v.get("evidence") or "none", "result": v.get("result") or RESULT_FOR_VERDICT[verdict],
            "verdict": verdict, "justification": v.get("justification", ""), "verified_at": stamp, "commit": commit,
            "worktree": "modified" if state["dirty"] else "clean",
        }
        if state["dirty"]:
            entry["worktree_digest"] = state["digest"]
        if evidence_digest:
            entry["evidence_sha256"] = evidence_digest
        model.setdefault("verification", []).append(entry)
        results[rid] = entry
    for rid in reqs:
        if rid in results:
            continue
        prev = previous.get(rid)
        if prev and prev.get("verdict"):
            # Keep the last recorded verdict for requirements not re-judged in this run (e.g. --only scope).
            results[rid] = {**prev, "carried_forward": True}
        else:
            results[rid] = {"requirement": rid, "verdict": "missing", "evidence": "none",
                            "justification": "No verdict supplied", "synthetic": True}

    # threat status roll-up: a threat is mitigated when all its mitigations' requirements are verified
    mits = model.get("mitigations") or []
    req_by_mit: Dict[str, List[str]] = {}
    for r in model.get("requirements") or []:
        for m in r.get("mitigations") or []:
            req_by_mit.setdefault(m, []).append(r["id"])
    decided = {d.get("threat") for d in model.get("decisions") or []}
    # A threat whose requirements are all verified or pending-ci waits only on CI: it stays open, but does not block.
    awaiting_ci: Set[str] = set()
    for t in model.get("threats") or []:
        at = t.setdefault("attributes", {})
        if at.get("status") in ("retired", "accepted", "transferred"):
            continue
        tm = [m for m in mits if t["id"] in ((m.get("attributes") or {}).get("threats") or [])]
        rids = [r for m in tm for r in req_by_mit.get(m["id"], [])]
        verdicts = [results.get(r, {}).get("verdict") for r in rids]
        if tm and rids and all(v == "verified" for v in verdicts):
            at["status"] = "mitigated"
            for m in tm:
                m.setdefault("attributes", {})["status"] = "verified"
        elif t["id"] in decided:
            at["status"] = next(d.get("status") for d in model["decisions"] if d.get("threat") == t["id"])
        else:
            at["status"] = "open"
            if tm and rids and all(v in ("verified", "pending-ci") for v in verdicts):
                awaiting_ci.add(t["id"])

    block_on = set((cfg.get("severity") or {}).get("block_on") or ["critical"])
    levels, matrix = severity_matrix(load_profiles(model_profiles(model, cfg)))
    open_blocking = [t["id"] for t in model.get("threats") or []
                     if (t.get("attributes") or {}).get("status") == "open" and t["id"] not in awaiting_ci
                     and effective_severity(t, levels, matrix) in block_on]
    expired = [d["id"] for d in model.get("decisions") or [] if str(d.get("expires", "9999")) < str(today())]
    # An SR is covered by a decision when every threat it addresses (via its mitigations) has an
    # unexpired accepted/transferred decision. Partial coverage or an expired decision never covers.
    live_decided = {d.get("threat") for d in model.get("decisions") or []
                    if d.get("id") not in expired and d.get("status") in ("accepted", "transferred")}
    mit_threats = {m.get("id"): (m.get("attributes") or {}).get("threats") or [] for m in mits}

    def covered_by_decision(rid: str) -> bool:
        threats = {t for m in reqs[rid].get("mitigations") or [] for t in mit_threats.get(m, [])}
        return bool(threats) and threats <= live_decided

    not_verified = [r for r, v in results.items() if v.get("verdict") != "verified"]
    risk_accepted = sorted(r for r in not_verified if covered_by_decision(r))
    pending_ci = sorted(r for r in not_verified if r not in risk_accepted and results[r].get("verdict") == "pending-ci")
    unverified = [r for r in not_verified if r not in risk_accepted and r not in pending_ci]
    drift_details = source_drift(paths, model)
    drift = [d["path"] for d in drift_details]
    settled = not open_blocking and not unverified and not expired and not drift
    status = ("CONVERGED" if not pending_ci else "PENDING CI") if settled else "NOT CONVERGED"

    # append remediation tasks — idempotent: a gap that already has an open convergence task is not duplicated
    appended: List[str] = []
    already_open: List[str] = []
    if paths.tasks and paths.tasks.exists() and (unverified or open_blocking):
        text = paths.tasks.read_text(encoding="utf-8")
        tasks = parse_tasks(paths.tasks)
        open_conv = open_convergence_tasks(text)
        pending_reqs = [rid for rid in sorted(unverified) if rid not in open_conv["requirements"]]
        pending_threats = [t_id for t_id in open_blocking if t_id not in open_conv["threats"]]
        already_open = sorted(set(unverified) & set(open_conv["requirements"])) + [t for t in open_blocking if t in open_conv["threats"]]
        tid = next_task_id(tasks, text)
        phase = next_phase_number(text)
        lines = ["", f"## Phase {phase}: Security Convergence", "",
                 f"**Purpose**: Close security gaps found by ThreatSpec converge on {stamp[:10]} (commit {commit}).", ""]
        for rid in pending_reqs:
            v = results[rid]
            req = reqs[rid]
            touch = sorted({p for m in req.get("mitigations") or [] for p in (index_by_id(mits).get(m, {}).get("attributes") or {}).get("touchpoints") or []})
            method = req.get("method") or "test"
            proof = {"ci": "Run the CI check locally and record it for", "scan": "Run the check and record it for"}.get(method, "Add a test for")
            what = {"missing": "Implement", "partial": "Complete", "implemented-unverified": proof}.get(v.get("verdict"), "Address")
            where = f" — touchpoints: {', '.join(touch)}" if touch else ""
            why = f"; {v.get('justification')}" if v.get("justification") else ""
            statement = str(req.get("statement", "")).rstrip(".")
            if method == "ci":
                mark = (f"; `threatspec.sh record --requirement {rid} -- <the CI command>` (judged pending-ci until "
                        f"`record --requirement {rid} --ci-url <run-url> --result pass` replaces it after the push)")
            elif method == "scan":
                mark = f"; `threatspec.sh record --requirement {rid} -- <command>`"
            elif paths.feature and evidence_markers(cfg, paths.repo):
                mark = f"; mark its test `{feature_marker(paths.repo, paths.feature.name, rid)}`"
            else:
                mark = "; name the test path in this task" + (f" and cover it in {touch[0]}" if touch else "")
            lines.append(f"- [ ] T{tid:03d} [{rid}] {what} {rid} ({statement}){where}{mark} [converge: {v.get('verdict')}{why}]")
            appended.append(f"T{tid:03d}")
            tid += 1
        for t_id in pending_threats:  # open_blocking stays the full list: it feeds the scoreboard
            lines.append(f"- [ ] T{tid:03d} [threatspec] Mitigate or decide open blocking threat `{t_id}` in threat-model.yaml")
            appended.append(f"T{tid:03d}")
            tid += 1
        if appended:
            paths.tasks.write_text(text.rstrip("\n") + "\n" + "\n".join(lines) + "\n", encoding="utf-8")

    # Written after the tasks append: a failure above leaves the model untouched, so a re-run starts clean.
    write_text(paths.model, dump_yaml(model))

    summary = {
        "feature": paths.feature.name if paths.feature else None, "feature_source": FEATURE_SOURCE["how"],
        "commit": commit, "timestamp": stamp,
        "status": status, "worktree": {"state": "modified" if state["dirty"] else "clean", "digest": state["digest"],
                                       "changed": state["changed"][:MAX_LISTED_CHANGES],
                                       "changed_total": len(state["changed"])},
        "threats": {"total": len([t for t in model.get("threats") or [] if (t.get("attributes") or {}).get("status") != "retired"]),
                    "open_blocking": open_blocking, "pending_ci": sorted(awaiting_ci)},
        "requirements": {"total": len(reqs),
                         "verified": sorted(r for r, v in results.items() if v.get("verdict") == "verified"),
                         "implemented_unverified": sorted(r for r, v in results.items() if v.get("verdict") == "implemented-unverified"),
                         "partial": sorted(r for r, v in results.items() if v.get("verdict") == "partial"),
                         "missing": sorted(r for r, v in results.items() if v.get("verdict") == "missing"),
                         "pending_ci": pending_ci, "risk_accepted": risk_accepted},
        "expired_decisions": expired, "drift": drift, "drift_details": drift_details,
        "appended_tasks": appended, "already_open_tasks_for": already_open,
        "verdicts": {r: {k: v.get(k) for k in ("verdict", "method", "evidence", "justification", "commit", "worktree",
                                               "evidence_sha256") if v.get(k) is not None} for r, v in results.items()},
    }
    if paths.security:
        write_text(paths.security / "convergence-report.json", json.dumps(summary, indent=2) + "\n")
        write_text(paths.security / "convergence-report.md", convergence_md(summary))
    return summary


def summary_worktree(s: Dict[str, Any]) -> Dict[str, Any]:
    w = s.get("worktree") or {}
    return {"commit": s.get("commit"), "dirty": w.get("state") == "modified", "changed": w.get("changed") or [],
            "count": w.get("changed_total", len(w.get("changed") or [])), "digest": w.get("digest")}


def drift_lines(s: Dict[str, Any], indent: str) -> List[str]:
    out = []
    for d in s.get("drift_details") or []:
        what = ": " + ", ".join(d["sections"]) if d.get("sections") else ""
        out.append(f"{indent}{d['path']}{what}. {d['advice']}")
    return out


def convergence_md(s: Dict[str, Any]) -> str:
    r = s["requirements"]
    w = s.get("worktree") or {}
    L = [f"## Security Convergence — {s.get('feature')}", "",
         f"Judged on {describe_worktree(summary_worktree(s))} · {s.get('timestamp')}", ""]
    if w.get("state") == "modified":
        listed = w.get("changed") or []
        more = w.get("changed_total", len(listed)) - len(listed)
        L += ["The verdicts describe the working tree, not the commit alone. Paths that differ from it "
              f"(digest `{w.get('digest')}`):", ""]
        L += [f"- `{c}`" for c in listed] + ([f"- … and {more} more"] if more > 0 else []) + [""]
    L += ["| Metric | Value |", "|---|---|",
          f"| Threats (active) | {s['threats']['total']} |",
          f"| Open blocking threats | {len(s['threats']['open_blocking'])} {', '.join(s['threats']['open_blocking'])} |",
          f"| Threats waiting only on CI | {len(s['threats'].get('pending_ci', []))} {', '.join(s['threats'].get('pending_ci', []))} |",
          f"| Security requirements | {r['total']} |",
          f"| verified | {len(r['verified'])} |",
          f"| pending CI (passing local run of the CI command) | {len(r.get('pending_ci', []))} {', '.join(r.get('pending_ci', []))} |",
          f"| implemented, unverified | {len(r['implemented_unverified'])} {', '.join(r['implemented_unverified'])} |",
          f"| partial | {len(r['partial'])} {', '.join(r['partial'])} |",
          f"| missing | {len(r['missing'])} {', '.join(r['missing'])} |",
          f"| covered by decision (not blocking) | {len(r.get('risk_accepted', []))} {', '.join(r.get('risk_accepted', []))} |",
          f"| Expired decisions | {len(s['expired_decisions'])} {', '.join(s['expired_decisions'])} |",
          f"| Planning drift (spec.md, plan.md) | {', '.join(s['drift']) or 'none'} |",
          "", f"**Status: {s['status']}**", ""]
    if s.get("drift_details"):
        L += ["Planning drift:", ""] + drift_lines(s, "- ") + [""]
    if r.get("pending_ci"):
        L += ["Pending CI: after the push, record each CI run: "
              + "; ".join(f"`threatspec.sh record --requirement {rid} --ci-url <run-url> --result pass`" for rid in r["pending_ci"]), ""]
    if s["appended_tasks"]:
        L.append(f"Appended tasks: {', '.join(s['appended_tasks'])}")
        L.append("")
    L += ["| Requirement | Verdict | Method | Evidence | Judged on | Justification |", "|---|---|---|---|---|---|"]
    for rid, v in sorted(s["verdicts"].items()):
        on = f"`{v.get('commit')}`" + (" + modified tree" if v.get("worktree") == "modified" else "") if v.get("commit") else ""
        L.append(f"| {rid} | {v.get('verdict')} | {v.get('method') or ''} | `{v.get('evidence') or ''}` | {on} | "
                 f"{md_escape(v.get('justification') or '')} |")
    return "\n".join(L) + "\n"


def scoreboard(s: Dict[str, Any]) -> str:
    r = s["requirements"]
    lines = [f"Security Convergence — {s.get('feature')} (from {s.get('feature_source', '?')})",
             f"Judged on {describe_worktree(summary_worktree(s)).replace('`', '')}", "",
             f"Threats (active)               {s['threats']['total']:>4}",
             f"  open blocking                {len(s['threats']['open_blocking']):>4}   {' '.join(s['threats']['open_blocking'])}".rstrip(),
             f"  waiting on CI                {len(s['threats'].get('pending_ci', [])):>4}   {' '.join(s['threats'].get('pending_ci', []))}".rstrip(),
             f"Security requirements          {r['total']:>4}",
             f"  verified                     {len(r['verified']):>4}",
             f"  pending CI                   {len(r.get('pending_ci', [])):>4}   {' '.join(r.get('pending_ci', []))}".rstrip(),
             f"  implemented, unverified      {len(r['implemented_unverified']):>4}   {' '.join(r['implemented_unverified'])}".rstrip(),
             f"  partial                      {len(r['partial']):>4}   {' '.join(r['partial'])}".rstrip(),
             f"  missing                      {len(r['missing']):>4}   {' '.join(r['missing'])}".rstrip(),
             f"  covered by decision          {len(r.get('risk_accepted', [])):>4}   {' '.join(r.get('risk_accepted', []))}".rstrip(),
             f"Expired decisions              {len(s['expired_decisions']):>4}",
             f"Planning drift                 {'yes' if s['drift'] else 'no':>4}   {' '.join(s['drift'])}".rstrip()]
    lines += drift_lines(s, "  ")
    lines += ["", f"Status: {s['status']}"]
    if r.get("pending_ci"):
        lines.append("Pending CI: everything else converged. After the push, record the CI run for "
                     + ", ".join(r["pending_ci"]) + " (`threatspec.sh record --requirement SR-### --ci-url <run-url> --result pass`)")
    if s["appended_tasks"]:
        lines.append(f"Appended {len(s['appended_tasks'])} task(s) to tasks.md: {', '.join(s['appended_tasks'])}")
    if s.get("already_open_tasks_for"):
        lines.append(f"Open convergence tasks already exist for: {', '.join(s['already_open_tasks_for'])} (not duplicated)")
    return "\n".join(lines)


EXIT_FOR_STATUS = {"CONVERGED": 0, "NOT CONVERGED": 1, "PENDING CI": 3}


# --------------------------------------------------------------------------- CLI

def cmd_paths(args: argparse.Namespace) -> int:
    p = get_paths(args)
    d = p.as_dict()
    # paths runs first in every command, including the one that repairs a broken model: never stop on a bad file.
    model = read_yaml(p.model)[0] if p.model and p.model.exists() else None
    problems = config_problems(p.repo, load_config(p.repo, strict=False), model if isinstance(model, dict) else None)
    d["CONFIG_WARNINGS"] = [f"{summary} — {rec}" for _, _, summary, rec in problems]
    for w in d["CONFIG_WARNINGS"]:
        print(f"warning: {w}", file=sys.stderr)
    if args.json:
        print(json.dumps(d, indent=2))
    else:
        for k, v in d.items():
            print(f"{k}: {v}")
    return 0 if p.feature else 1


def note_missing_baseline(p: Paths, cfg: Dict[str, Any]) -> None:
    base = configured_baseline(p.repo, cfg)
    if base and not base.exists():
        print(f"note: model.baseline is configured ({base.relative_to(p.repo).as_posix()}) but absent, so the model gets "
              "`extends: null`; run `threatspec.sh baseline init --link` to create and link it", file=sys.stderr)


def cmd_config(args: argparse.Namespace) -> int:
    explicit_repo = getattr(args, "repo", None)
    repo = Path(explicit_repo).resolve() if explicit_repo else find_repo_root(Path.cwd())
    live = repo / CONFIG_DIR / CONFIG_FILES[0]
    if args.action == "show":
        cfg = load_config(repo)
        print(json.dumps({"effective": cfg, "evidence_markers": evidence_markers(cfg, repo),
                          "test_patterns": test_patterns(cfg),
                          "files": [(CONFIG_DIR / n).as_posix() for n in CONFIG_FILES if (repo / CONFIG_DIR / n).exists()],
                          "validator": "built-in (JSON Schema 2020-12 subset of schemas/threat-model.schema.json)",
                          "engine": VERSION}, indent=2, default=str))
        return 0
    if args.action == "restore":
        backup = repo / CONFIG_BACKUP
        if not backup.exists():
            raise SystemExit(f"threatspec: no backup at {CONFIG_BACKUP.as_posix()}")
        old, new = flatten_config(load_yaml(live) or {}) if live.exists() else {}, flatten_config(load_yaml(backup) or {})
        for k in sorted(set(old) | set(new)):
            if old.get(k) != new.get(k):
                print(f"{k}: {old.get(k)!r} → {new.get(k)!r}")
        if args.dry_run:
            print("config restore: dry run, nothing written")
            return 0
        write_text(live, backup.read_text(encoding="utf-8"))
        print(f"restored: {live.relative_to(repo).as_posix()} from {CONFIG_BACKUP.as_posix()}")
    problems = config_problems(repo, load_config(repo, strict=False))
    for sev, _where, summary, rec in problems:
        print(f"{sev.upper()}: {summary} — {rec}")
    if not problems:
        print("config: no problems")
    return 1 if any(SEVERITY_ORDER[sev] >= 1 for sev, *_ in problems) else 0


def cmd_init(args: argparse.Namespace) -> int:
    p = get_paths(args)
    if not p.feature:
        raise SystemExit("threatspec: no feature directory found; pass --feature-dir")
    cfg = load_config(p.repo)
    if p.model.exists() and not args.force:
        print(f"exists: {p.model}")
        return 0
    note_missing_baseline(p, cfg)
    model = empty_model(args.project_id or p.feature.name, args.name or p.feature.name, cfg.get("profiles") or ["stride"],
                        default_extends(p, cfg))
    model["threatspec"]["sources"] = sources_for(p)
    write_text(p.model, dump_yaml(model))
    print(f"created: {p.model}")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    if args.model:
        path = Path(args.model)
    else:
        p = get_paths(args)
        if not p.feature:
            raise SystemExit("threatspec: no feature directory found; pass a model path or --feature-dir")
        path = p.model
    model = load_model(path)
    baseline = load_baseline(model, path)
    errors = schema_validate(model)
    errors += (reference_errors(merged_view(model, baseline)) + baseline_conflicts(model, baseline)
               + baseline_missing(model, path))
    if args.json:
        print(json.dumps({"valid": not errors, "errors": errors}, indent=2))
    else:
        for e in errors:
            print(f"ERROR: {e}")
        print("valid" if not errors else f"{len(errors)} error(s)")
    return 0 if not errors else 1


def cmd_merge(args: argparse.Namespace) -> int:
    p = get_paths(args)
    if not p.feature:
        raise SystemExit("threatspec: no feature directory found; pass --feature-dir")
    cfg = load_config(p.repo)
    incoming_path = Path(args.incoming) if args.incoming else p.security / (PATCH_FILE if args.patch else INCOMING_FILE)
    if not incoming_path.exists():
        raise SystemExit(f"threatspec: {incoming_path} not found")
    incoming = normalize_acceptance(load_model(incoming_path))
    key_errors = unknown_key_errors(incoming, existing=load_model(p.model) if args.patch and p.model.exists() else None)
    if key_errors:
        for e in key_errors:
            print(f"ERROR: {e}", file=sys.stderr)
        print(f"threatspec: {incoming_path} rejected, {len(key_errors)} unknown key(s); nothing was written. "
              "Write free text in block style and quote it.", file=sys.stderr)
        return 1
    removed: Set[str] = set()
    notes: List[str] = []
    if args.patch:
        if not p.model.exists():
            raise SystemExit("threatspec: merge --patch needs an existing threat-model.yaml; run a full merge first")
        existing = load_model(p.model)
        incoming, removed, patch_errors = apply_patch(existing, incoming)
        if patch_errors:
            for e in patch_errors:
                print(f"ERROR: {e}", file=sys.stderr)
            print(f"threatspec: patch rejected, {len(patch_errors)} error(s); nothing was written", file=sys.stderr)
            return 1
    else:
        if "remove" in incoming:
            raise SystemExit("threatspec: `remove:` is only valid in a patch; re-run with `merge --patch`")
        if not p.model.exists():
            note_missing_baseline(p, cfg)
        existing = load_model(p.model) if p.model.exists() else empty_model(
            p.feature.name, p.feature.name, cfg.get("profiles") or ["stride"], default_extends(p, cfg))
    profiles = load_profiles((incoming.get("threatspec") or {}).get("profiles") or (existing.get("threatspec") or {}).get("profiles") or cfg.get("profiles") or ["stride"])
    merged, stats = merge_models(existing, incoming, p, profiles, removed, notes,
                                 record_sources=not args.patch or args.record_sources)
    baseline = load_baseline(merged, p.model)
    errors = (schema_validate(merged) + reference_errors(merged_view(merged, baseline))
              + baseline_conflicts(merged, baseline) + baseline_missing(merged, p.model))
    if errors and not args.allow_invalid:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        print(f"threatspec: merge rejected, {len(errors)} validation error(s); fix the incoming model", file=sys.stderr)
        return 1
    if args.dry_run:
        print(dump_yaml(merged))
    else:
        write_text(p.model, dump_yaml(merged))
        print(f"{'patched' if args.patch else 'merged'}: {p.model}")
    for n in notes:
        print(f"note: {n}", file=sys.stderr)
    print(json.dumps(stats))
    return 0


def cmd_fmt(args: argparse.Namespace) -> int:
    """Normalise an agent-written incoming model, patch, or verdicts file: block style, quoted free text,
    acceptance sentences split, unknown keys reported."""
    if args.file:
        target = Path(args.file)
    else:
        p = get_paths(args)
        if not p.security:
            raise SystemExit("threatspec: no feature directory found; pass a file or --feature-dir")
        target = next((p.security / n for n in (PATCH_FILE, INCOMING_FILE) if (p.security / n).exists()), None)
        if target is None:
            raise SystemExit(f"threatspec: no {PATCH_FILE} or {INCOMING_FILE} under {p.security}")
    original = target.read_text(encoding="utf-8")
    doc = load_yaml(target)
    if not isinstance(doc, (dict, list)):
        raise SystemExit(f"threatspec: {target} is not a mapping or list")
    if isinstance(doc, dict):
        doc = normalize_acceptance(doc)
        errors = unknown_key_errors(doc)
        verdicts = doc.get("verdicts") if isinstance(doc.get("verdicts"), list) else None
    else:
        errors, verdicts = [], doc
    for v in verdicts or []:
        if isinstance(v, dict) and set(v) - VERDICT_KEYS:
            errors.append(f"verdict {v.get('requirement')}: unknown key(s) {', '.join(sorted(set(v) - VERDICT_KEYS))}")
    text = yaml.safe_dump(order_keys(doc, KEY_ORDER["root"]) if isinstance(doc, dict) else doc, sort_keys=False,
                          allow_unicode=True, width=110, default_flow_style=False)
    for e in errors:
        print(f"ERROR: {e}", file=sys.stderr)
    if text == original:
        print(f"formatted: {target} (unchanged)")
    elif args.check:
        print(f"would reformat: {target}")
        return 1
    else:
        write_text(target, text)
        print(f"formatted: {target}")
    return 1 if errors else 0


def cmd_rehash(args: argparse.Namespace) -> int:
    """Re-record source hashes without touching the model: for edits that change no asset, flow, surface, or boundary."""
    p = get_paths(args)
    if not p.feature or not p.model.exists():
        raise SystemExit("threatspec: threat-model.yaml not found; run the model command first")
    model = load_model(p.model)
    ts = model.setdefault("threatspec", {})
    recorded = {k: v.get("sha256") for k, v in recorded_sources(model).items()}
    current = sources_for(p)
    changed = []
    records = recorded_sources(model)
    for s in current:
        state = "unchanged" if recorded.get(s["path"]) == s["sha256"] else ("changed" if recorded.get(s["path"]) else "new")
        if state != "unchanged":
            changed.append(s["path"])
        sections = section_changes(records[s["path"]], s) if state == "changed" else None
        print(f"{s['path']}: {state}" + (f" ({', '.join(sections)})" if sections else ""))
    for gone in sorted(set(recorded) - {s["path"] for s in current}):
        changed.append(gone)
        print(f"{gone}: removed")
    untracked = [s["path"] for s in current if not isinstance((records.get(s["path"]) or {}).get("sections"), dict)]
    if not changed and not untracked:
        print("rehash: hashes already current")
        return 0
    if not changed:
        print(f"rehash: recording section hashes for {', '.join(untracked)}")
    if args.dry_run:
        print("rehash: dry run, nothing written")
        return 0
    ts["sources"] = current
    write_text(p.model, dump_yaml(model))
    if not changed:
        return 0
    print(f"rehashed: {p.model} ({', '.join(changed)}). This records that the model still holds for the edited "
          "source; if the edit added an asset, flow, surface, or trust boundary, re-run the model command instead.")
    return 0


def configured_baseline(repo: Path, cfg: Dict[str, Any]) -> Optional[Path]:
    value = (cfg.get("model") or {}).get("baseline")
    return (repo / value) if isinstance(value, str) and value else None


def default_extends(p: Paths, cfg: Dict[str, Any]) -> Optional[str]:
    """`extends` for a new feature model: the configured baseline, relative to the feature, once it exists."""
    base = configured_baseline(p.repo, cfg)
    return os.path.relpath(base, p.feature).replace(os.sep, "/") if base and base.exists() and p.feature else None


def rename_refs(obj: Any, renames: Dict[str, str]) -> Any:
    """Replace every string equal to a renamed id. Ids are distinctive (`threat.…`, `asset.…`), so an exact
    match is a reference."""
    if isinstance(obj, dict):
        return {k: rename_refs(v, renames) for k, v in obj.items()}
    if isinstance(obj, list):
        return [rename_refs(i, renames) for i in obj]
    return renames.get(obj, obj) if isinstance(obj, str) else obj


PROMOTABLE = STRUCTURE_LISTS + ("threats", "mitigations", "decisions")


def baseline_promote(model: Dict[str, Any], baseline: Dict[str, Any], ids: Sequence[str]
                     ) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, str], List[str]]:
    """Move entries from a feature model into the baseline. Returns (model, baseline, renames, errors).

    Promotable: trust zones, assets, components, dataflows, threats, mitigations, decisions, actors, and
    `disposition:<technique>` (`disposition:*` for all). Requirements and verification stay in the feature:
    tasks and evidence are per feature. An entry identical to the baseline's is dropped from the feature; a
    different one under the same id is renamed `<id>-2`, `<id>-3`, … and every reference follows."""
    model, baseline = copy.deepcopy(model), copy.deepcopy(baseline)
    errors: List[str] = []
    renames: Dict[str, str] = {}
    mts, bts = model.setdefault("threatspec", {}), baseline.setdefault("threatspec", {})
    taken = {i.get("id") for k in ENTITY_LISTS for i in (model.get(k) or []) + (baseline.get(k) or [])}
    taken |= {a.get("id") for a in (mts.get("actors") or []) + (bts.get("actors") or [])}
    moves: List[Tuple[str, Dict[str, Any]]] = []
    wanted = list(dict.fromkeys(str(i) for i in ids))
    if "disposition:*" in wanted:
        wanted.remove("disposition:*")
        wanted = list(dict.fromkeys(wanted + [f"disposition:{d.get('technique')}" for d in mts.get("dispositions") or []]))
    for rid in wanted:
        if rid.startswith("disposition:"):
            tech = rid.split(":", 1)[1]
            d = next((x for x in mts.get("dispositions") or [] if x.get("technique") == tech), None)
            if d is None:
                errors.append(f"promote: the feature records no disposition for '{tech}'")
                continue
            have = next((x for x in bts.get("dispositions") or [] if x.get("technique") == tech), None)
            if have is not None and have != d:
                errors.append(f"promote: the baseline already records '{tech}' as {have.get('disposition')}; "
                              "edit the baseline or drop the feature's disposition")
                continue
            mts["dispositions"] = [x for x in mts["dispositions"] if x is not d]
            if have is None:
                bts.setdefault("dispositions", []).append(d)
            continue
        key = next((k for k in PROMOTABLE if rid in index_by_id(model.get(k))), None)
        if key is None and rid in index_by_id(mts.get("actors")):
            key = "actors"
        if key is None:
            stays = "requirements and verification stay feature-local" if rid.startswith(("SR-", "verification.")) else "no such entry in the feature model"
            errors.append(f"promote: '{rid}' cannot be promoted ({stays})")
            continue
        moves.append((key, next(i for i in (mts["actors"] if key == "actors" else model[key]) if i.get("id") == rid)))
    def as_promoted(key: str, item: Dict[str, Any]) -> Dict[str, Any]:
        item = copy.deepcopy(item)
        if key == "mitigations":  # the requirement → mitigation link lives on the feature's requirement
            (item.get("attributes") or {}).pop("requirements", None)
        return item

    for key, item in moves:
        pool = bts.get("actors") if key == "actors" else baseline.get(key)
        have = index_by_id(pool).get(item["id"])
        if have is not None and have != as_promoted(key, item):
            n = 2
            while f"{item['id']}-{n}" in taken:
                n += 1
            renames[item["id"]] = f"{item['id']}-{n}"
            taken.add(renames[item["id"]])
    model = rename_refs(model, renames)
    mts = model["threatspec"]
    for key, item in moves:
        new_id = renames.get(item["id"], item["id"])
        holder = mts if key == "actors" else model
        moved = next(i for i in holder[key] if i.get("id") == new_id)
        holder[key] = [i for i in holder[key] if i is not moved]
        moved = as_promoted(key, moved)
        target = bts if key == "actors" else baseline
        if new_id not in index_by_id(target.get(key)):
            target.setdefault(key, []).append(moved)
    for e in reference_errors(baseline):
        errors.append(f"promote: the baseline would reference a feature entry ({e}); promote that entry too")
    return model, baseline, renames, errors


def cmd_record(args: argparse.Namespace) -> int:
    p = get_paths(args)
    if not p.feature or not p.model.exists():
        raise SystemExit("threatspec: threat-model.yaml not found; run the model command first")
    reqs = index_by_id(load_model(p.model).get("requirements"))
    if args.requirement not in reqs:
        raise SystemExit(f"threatspec: {args.requirement} is not a requirement of {p.feature.name}")
    argv = list(args.argv or [])
    if argv[:1] == ["--"]:
        argv = argv[1:]
    out, rec = run_record(p, args.requirement, argv, adapter=args.adapter, ci_url=args.ci_url, result=args.result,
                          keep_output=not args.no_output, timeout=args.timeout)
    state = "passed" if rec["passed"] else "failed"
    detail = f" (exit {rec['exit_code']})" if "exit_code" in rec else ""
    print(f"recorded: {out.relative_to(p.repo).as_posix()} — {args.requirement} {state}{detail}")
    if rec.get("dirty"):
        n = rec.get("changed_total", 0)
        print(f"note: taken on a modified working tree (base {rec.get('commit')}, {n} changed path{'s' if n != 1 else ''}, "
              f"{rec.get('worktree_digest')}); it stays current only while the tree is identical"
              + ("; a CI record is current only on a clean tree at its commit" if rec.get("kind") == "ci" else ""),
              file=sys.stderr)
    return 0 if rec["passed"] else 1


def cmd_baseline(args: argparse.Namespace) -> int:
    explicit_repo = getattr(args, "repo", None)
    repo = Path(explicit_repo).resolve() if explicit_repo else find_repo_root(Path.cwd())
    cfg = load_config(repo)
    base = configured_baseline(repo, cfg)
    if base is None:
        raise SystemExit("threatspec: model.baseline is not configured in threatspec-config.yml")
    rel = base.relative_to(repo).as_posix() if base.is_relative_to(repo) else str(base)
    if args.action == "init":
        if base.exists() and not args.force:
            print(f"exists: {rel}")
        else:
            model = empty_model(repo.name, f"{repo.name} baseline", cfg.get("profiles") or ["stride"], None)
            model["threatspec"].pop("extends")
            write_text(base, dump_yaml(model))
            print(f"created: {rel}")
        if args.link:
            for name, d in feature_paths(repo).items():
                mp = d / MODEL_FILE
                if not mp.exists():
                    continue
                m = load_model(mp)
                if not (m.get("threatspec") or {}).get("extends"):
                    m.setdefault("threatspec", {})["extends"] = os.path.relpath(base, d).replace(os.sep, "/")
                    write_text(mp, dump_yaml(m))
                    print(f"linked: {name}")
        return 0
    p = get_paths(args)
    if not p.feature or not p.model.exists():
        raise SystemExit("threatspec: threat-model.yaml not found; run the model command first")
    if not base.exists():
        raise SystemExit(f"threatspec: {rel} does not exist; run `baseline init` first")
    model = load_model(p.model)
    linked = baseline_path(model, p.model)
    if linked and linked.resolve() != base.resolve():
        raise SystemExit(f"threatspec: the feature extends {model['threatspec']['extends']}, not {rel}")
    model, baseline, renames, errors = baseline_promote(model, load_model(base), args.ids)
    model["threatspec"]["extends"] = model["threatspec"].get("extends") or os.path.relpath(base, p.feature).replace(os.sep, "/")
    errors += reference_errors(merged_view(model, baseline)) + baseline_conflicts(model, baseline)
    if errors:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        print(f"threatspec: promote rejected, {len(errors)} error(s); nothing was written", file=sys.stderr)
        return 1
    for old, new in sorted(renames.items()):
        print(f"renamed: {old} → {new} (the baseline already has a different {old})")
    if args.dry_run:
        print(dump_yaml(baseline))
        return 0
    write_text(base, dump_yaml(baseline))
    write_text(p.model, dump_yaml(model))
    print(f"promoted to {rel}: {', '.join(args.ids)}")
    return 0


def cmd_techniques(args: argparse.Namespace) -> int:
    names = [n.strip() for n in (args.profiles or "").split(",") if n.strip()]
    if not names:
        try:
            p = get_paths(args)
        except SystemExit:  # needs no feature: a stale feature.json must not stop it
            explicit_repo = getattr(args, "repo", None)
            p = Paths(Path(explicit_repo).resolve() if explicit_repo else find_repo_root(Path.cwd()), None)
        if p.feature and p.model.exists():
            names = (load_model(p.model).get("threatspec") or {}).get("profiles") or []
        names = names or load_config(p.repo).get("profiles") or ["stride"]
    catalog = profile_catalog(names)
    text = json.dumps({"profiles": catalog}, indent=2) + "\n" if args.format == "json" else catalog_md(catalog)
    if args.output:
        write_text(Path(args.output), text)
        print(f"written: {args.output}")
    else:
        sys.stdout.write(text)
    return 0


def cmd_render(args: argparse.Namespace) -> int:
    p = get_paths(args)
    if not p.feature or not p.model.exists():
        raise SystemExit("threatspec: threat-model.yaml not found; run init or merge first")
    cfg = load_config(p.repo)
    model = load_model(p.model)
    view = merged_view(model, load_baseline(model, p.model))
    out = []
    if (cfg.get("model") or {}).get("render_markdown", True) and not args.no_markdown:
        write_text(p.render, render_markdown(model, view, p, cfg))
        out.append(str(p.render))
    if (cfg.get("model") or {}).get("write_requirements_to_spec", True) and not args.no_spec and p.spec.exists():
        action = upsert_sr_block(p.spec, sr_block(model))
        out.append(f"{p.spec} ({action} SR block)")
    for o in out:
        print(f"rendered: {o}")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    p = get_paths(args)
    if not p.feature:
        raise SystemExit("threatspec: no feature directory found; pass --feature-dir")
    cfg = load_config(p.repo)
    enforcement = args.enforcement or cfg.get("enforcement", "warn")
    if args.strict:
        enforcement = "strict"  # the report must say what the exit code enforces
    findings, metrics = run_checks(p, cfg)
    if args.format == "json":
        text = json.dumps({"findings": [f.as_dict() for f in findings], "metrics": metrics,
                           "worst": worst_severity(findings), "enforcement": enforcement}, indent=2) + "\n"
    elif args.format == "sarif":
        text = report_sarif(findings, p)
    else:
        text = report_md(findings, metrics, p, enforcement)
    if args.output:
        write_text(Path(args.output), text)
        print(f"written: {args.output}")
    else:
        sys.stdout.write(text)
    if args.persist and p.security:
        write_text(p.security / "check-report.md", report_md(findings, metrics, p, enforcement))
    return exit_code_for(findings, strict=(enforcement == "strict") or args.strict)


def cmd_coverage(args: argparse.Namespace) -> int:
    p = get_paths(args)
    if not p.feature or not p.model.exists():
        raise SystemExit("threatspec: threat-model.yaml not found; run the model command first")
    c = coverage(p, load_config(p.repo))
    text = json.dumps(c, indent=2) + "\n" if args.format == "json" else coverage_md(c)
    if args.output:
        write_text(Path(args.output), text)
        print(f"written: {args.output}")
    else:
        sys.stdout.write(text)
    return 0


def cmd_converge_scan(args: argparse.Namespace) -> int:
    p = get_paths(args)
    if not p.feature:
        raise SystemExit("threatspec: no feature directory found; pass --feature-dir")
    cfg = load_config(p.repo)
    data = converge_scan(p, cfg)
    if args.output:
        write_text(Path(args.output), json.dumps(data, indent=2) + "\n")
        print(f"written: {args.output}")
    else:
        print(json.dumps(data, indent=2))
    return 0


def cmd_converge_apply(args: argparse.Namespace) -> int:
    p = get_paths(args)
    if not p.feature or not p.model.exists():
        raise SystemExit("threatspec: threat-model.yaml not found")
    cfg = load_config(p.repo)
    only = [s.strip() for s in args.only.split(",") if s.strip()] if args.only else None
    summary = converge_apply(p, cfg, Path(args.verdicts), args.commit, only)
    if not args.no_render:
        model = load_model(p.model)
        write_text(p.render, render_markdown(model, merged_view(model, load_baseline(model, p.model)), p, cfg))
    print(scoreboard(summary))
    return EXIT_FOR_STATUS[summary["status"]]


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="threatspec", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    repo_help = "Repository root (default: auto-detect from cwd)"
    feature_help = ("Feature directory (default: SPECIFY_FEATURE_DIRECTORY, .specify/feature.json, SPECIFY_FEATURE, "
                    "branch name, newest spec)")
    ap.add_argument("--version", action="version", version=f"threatspec {VERSION} (Python {sys.version.split()[0]}, "
                    f"PyYAML {yaml.__version__}, built-in schema validation)")
    ap.add_argument("--repo", help=repo_help)
    ap.add_argument("--feature-dir", help=feature_help)
    # The same options after the subcommand; SUPPRESS keeps a value given before it.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--repo", default=argparse.SUPPRESS, help=repo_help)
    common.add_argument("--feature-dir", default=argparse.SUPPRESS, help=feature_help)
    sub = ap.add_subparsers(dest="cmd", required=True)
    _add_parser = sub.add_parser
    sub.add_parser = lambda *a, **k: _add_parser(*a, parents=[common], **k)  # type: ignore[method-assign]

    s = sub.add_parser("paths", help="Resolve artifact paths"); s.add_argument("--json", action="store_true"); s.set_defaults(fn=cmd_paths)
    s = sub.add_parser("init", help="Create an empty threat model"); s.add_argument("--project-id"); s.add_argument("--name")
    s.add_argument("--force", action="store_true"); s.set_defaults(fn=cmd_init)
    s = sub.add_parser("validate", help="Validate a model file (default: the feature's threat-model.yaml)"); s.add_argument("model", nargs="?"); s.add_argument("--json", action="store_true"); s.set_defaults(fn=cmd_validate)
    s = sub.add_parser("merge", help="Merge an incoming model into the feature model")
    s.add_argument("--incoming", help="Default: security/incoming-threat-model.yaml, with --patch security/incoming-threat-model.patch.yaml")
    s.add_argument("--patch", action="store_true", help="Incoming is a partial document keyed by id (RFC 7396 per entry, optional `remove:` list)")
    s.add_argument("--record-sources", action="store_true",
                   help="With --patch: re-record the spec.md/plan.md hashes (the patch accounts for their edits)")
    s.add_argument("--dry-run", action="store_true"); s.add_argument("--allow-invalid", action="store_true"); s.set_defaults(fn=cmd_merge)
    s = sub.add_parser("fmt", help="Normalise an agent-written incoming, patch, or verdicts file (default: the feature's patch, else incoming)")
    s.add_argument("file", nargs="?"); s.add_argument("--check", action="store_true", help="Exit 1 if the file would change")
    s.set_defaults(fn=cmd_fmt)
    s = sub.add_parser("rehash", help="Re-record spec.md/plan.md hashes after an edit that left the model valid")
    s.add_argument("--dry-run", action="store_true"); s.set_defaults(fn=cmd_rehash)
    s = sub.add_parser("record", help="Run a command once (or record a CI run) and store its outcome as evidence for a requirement")
    s.add_argument("--requirement", required=True, help="SR-### of the feature")
    s.add_argument("--adapter", default="auto", help="cargo-mutants | cargo-deny | none | auto (from the command)")
    s.add_argument("--ci-url", help="URL of the CI run that proves the requirement")
    s.add_argument("--result", choices=["pass", "fail"], help="Outcome of the CI run (required with --ci-url alone)")
    s.add_argument("--no-output", action="store_true", help="Store exit code and summary, not stdout/stderr")
    s.add_argument("--timeout", type=float, help="Seconds before the command is stopped (default: none)")
    s.add_argument("argv", nargs=argparse.REMAINDER, help="-- <command> [args…]")
    s.set_defaults(fn=cmd_record)
    s = sub.add_parser("baseline", help="Create the project baseline, or promote feature entries into it")
    bsub = s.add_subparsers(dest="action", required=True)
    b = bsub.add_parser("init", help="Write an empty project model at model.baseline", parents=[common])
    b.add_argument("--force", action="store_true", help="Overwrite an existing baseline")
    b.add_argument("--link", action="store_true", help="Set `extends` in every feature model that has none")
    b = bsub.add_parser("promote", help="Move structure, threats, mitigations, decisions, actors, or "
                        "disposition:<technique> (disposition:* for all) from the feature into the baseline", parents=[common])
    b.add_argument("ids", nargs="+"); b.add_argument("--dry-run", action="store_true")
    s.set_defaults(fn=cmd_baseline)
    s = sub.add_parser("config", help="check: report ignored or contradictory configuration; show: the effective "
                       "configuration; restore: bring back the configuration a reinstall backed up")
    s.add_argument("action", choices=["check", "show", "restore"])
    s.add_argument("--dry-run", action="store_true", help="With restore: show the difference, write nothing")
    s.set_defaults(fn=cmd_config)
    s = sub.add_parser("techniques", help="List profile surfaces, techniques, and mitigation patterns")
    s.add_argument("--profiles", "--profile", dest="profiles", help="Comma-separated profile ids (default: the feature model's, then config, then stride)")
    s.add_argument("--format", choices=["md", "json"], default="md"); s.add_argument("--output"); s.set_defaults(fn=cmd_techniques)
    s = sub.add_parser("render", help="Render Markdown and the SR block"); s.add_argument("--no-spec", action="store_true")
    s.add_argument("--no-markdown", action="store_true"); s.set_defaults(fn=cmd_render)
    s = sub.add_parser("check", help="Run gap checks"); s.add_argument("--format", choices=["md", "json", "sarif"], default="md")
    s.add_argument("--output"); s.add_argument("--persist", action="store_true"); s.add_argument("--strict", action="store_true")
    s.add_argument("--enforcement", choices=["warn", "strict"]); s.set_defaults(fn=cmd_check)
    s = sub.add_parser("coverage", help="Technique × surface × threat/disposition and SR → threat/mitigation/task tables")
    s.add_argument("--format", choices=["md", "json"], default="md"); s.add_argument("--output"); s.set_defaults(fn=cmd_coverage)
    s = sub.add_parser("converge-scan", help="Collect evidence facts per requirement"); s.add_argument("--output"); s.set_defaults(fn=cmd_converge_scan)
    s = sub.add_parser("converge-apply", help="Record verdicts and write the convergence report"); s.add_argument("--verdicts", required=True)
    s.add_argument("--commit"); s.add_argument("--no-render", action="store_true")
    s.add_argument("--only", help="Comma-separated SR ids judged in this run; others keep their last verdict"); s.set_defaults(fn=cmd_converge_apply)
    return ap


def utf8_streams() -> None:
    """Reports carry →, —, × and ≥. On Windows a pipe (how agents read the engine) defaults to the ANSI code page,
    where printing them raises UnicodeEncodeError: write UTF-8 everywhere."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure") and (getattr(stream, "encoding", "") or "").lower().replace("-", "") != "utf8":
            try:
                stream.reconfigure(encoding="utf-8")
            except (ValueError, OSError):
                pass


def main(argv: Optional[List[str]] = None) -> int:
    utf8_streams()
    args = build_parser().parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
