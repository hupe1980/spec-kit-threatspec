import json
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = ROOT / "schemas" / "threat-model.schema.json"
GOOD = ROOT / "tests" / "fixtures" / "rag-assistant" / "specs" / "007-rag-assistant" / "threat-model.yaml"
BROKEN = ROOT / "tests" / "fixtures" / "broken" / "threat-model.yaml"


def test_schema_is_valid_json_schema():
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    assert schema["$schema"].endswith("2020-12/schema")
    assert set(schema["required"]) == {"otmVersion", "project", "threatspec"}


def test_good_fixture_passes_engine_validation(engine):
    model = engine.load_yaml(GOOD)
    assert engine.schema_validate(model) == []
    assert engine.reference_errors(model) == []


def test_broken_fixture_reports_dangling_reference(engine):
    model = engine.load_yaml(BROKEN)
    errs = engine.reference_errors(model)
    assert any("asset.missing" in e for e in errs)


def test_validation_catches_required_fields(engine):
    errs = engine.schema_validate({"otmVersion": "0.2.0", "project": {"id": "x", "name": "x"}, "threatspec": {"version": "0.1"},
                                   "threats": [{"id": "threat.x", "name": "x", "categories": [], "risk": {"likelihood": 200}}]})
    assert any("categories" in e for e in errs)
    assert any("likelihood" in e for e in errs)
    assert any("attributes" in e for e in errs)


def test_validation_rejects_ids_the_schema_rejects_on_every_machine(engine):
    """The engine validates the schema itself: an underscore in an id fails whether or not jsonschema is installed."""
    model = engine.load_yaml(GOOD)
    model["assets"][0]["id"] = "asset.with_underscore"
    assert any("with_underscore" in e for e in engine.schema_validate(model))
    bad = engine.load_yaml(BROKEN)
    bad["threats"][0]["attributes"]["status"] = "bogus"
    assert any("bogus" in e for e in engine.schema_validate(bad))


def test_schema_uses_only_keywords_the_engine_validates(engine):
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    found = set()

    def walk(node, in_props=False):
        if isinstance(node, dict):
            for k, v in node.items():
                if not in_props:
                    found.add(k)
                walk(v, in_props=(k in ("properties", "$defs") and not in_props))
        elif isinstance(node, list):
            for item in node:
                walk(item)
    walk(schema)
    assert found <= engine.SCHEMA_KEYWORDS, found - engine.SCHEMA_KEYWORDS


def test_validation_agrees_with_jsonschema_when_available(engine):
    jsonschema = pytest.importorskip("jsonschema")
    import copy
    import random
    validator = jsonschema.Draft202012Validator(json.loads(SCHEMA.read_text(encoding="utf-8")))
    base = engine.load_yaml(ROOT / "templates" / "example-threat-model.yaml")
    rng = random.Random(7)

    def mutate(o):
        if isinstance(o, dict) and o:
            k = rng.choice(list(o))
            r = rng.random()
            if r < 0.2:
                del o[k]
            elif r < 0.45:
                o[k] = rng.choice([None, 1, "x", [], {}, True, -5, 500, "bad_id"])
            elif r < 0.55:
                o["zz_extra"] = 1
            else:
                mutate(o[k])
        elif isinstance(o, list) and o:
            i = rng.randrange(len(o))
            if rng.random() < 0.3:
                o[i] = rng.choice([None, "x", {}])
            else:
                mutate(o[i])
    for _ in range(400):
        m = copy.deepcopy(base)
        for _ in range(rng.randint(1, 3)):
            mutate(m)
        assert bool(engine.schema_validate(m)) == bool(list(validator.iter_errors(m))), m


def test_template_skeleton_is_parseable_and_shaped():
    tpl = yaml.safe_load((ROOT / "templates" / "threat-model.yaml").read_text(encoding="utf-8"))
    for key in ("otmVersion", "project", "threatspec", "threats", "mitigations", "requirements", "verification", "decisions"):
        assert key in tpl


def test_example_model_is_valid_and_complete(engine):
    path = ROOT / "templates" / "example-threat-model.yaml"
    model = engine.load_yaml(path)
    assert engine.schema_validate(model) == []
    assert engine.reference_errors(engine.merged_view(model, None)) == []
    for key in ("trustZones", "assets", "components", "dataflows", "threats", "mitigations", "requirements",
                "verification", "decisions"):
        assert model[key], f"example has no {key}"
    for key in ("actors", "surfaces", "dispositions", "exclusions"):
        assert model["threatspec"][key], f"example has no threatspec.{key}"
    tpl = yaml.safe_load((ROOT / "templates" / "threat-model.yaml").read_text(encoding="utf-8"))
    assert set(model["threatspec"]) <= set(tpl["threatspec"]), "the skeleton lacks a threatspec key the example uses"


def test_profiles_are_consistent():
    for name in ("stride", "llm", "agent"):
        prof = yaml.safe_load((ROOT / "profiles" / f"{name}.yaml").read_text(encoding="utf-8"))
        assert prof["profile"]["id"] == name
        surfaces = {s["id"] for s in prof.get("surfaces", [])}
        patterns = {m["id"] for m in prof.get("mitigation_patterns", [])}
        for tech in prof["techniques"]:
            assert tech["category"] in {"Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Denial of Service", "Elevation of Privilege"}
            for s in tech.get("surfaces", []):
                assert s in surfaces, f"{name}: technique {tech['id']} uses undeclared surface {s}"
            for m in tech.get("mitigations", []):
                assert m in patterns, f"{name}: technique {tech['id']} suggests undeclared mitigation {m}"
