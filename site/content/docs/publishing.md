+++
title = "Publishing checklist"
description = "Checklist mapped to Spec Kit's extension publishing guide: manifest requirements, the release process, and how to submit to the community catalog."
weight = 70
template = "docs-page.html"
+++

Mapped to Spec Kit's `extensions/EXTENSION-PUBLISHING-GUIDE.md` and the Extension Submission issue template.

## Before tagging

| Guide requirement | Where it is satisfied |
|---|---|
| `extension.yml` with valid id, semver, description under 100 characters, public repository URL, 2–5 lowercase tags | `extension.yml`; enforced by `tests/test_manifest.py` |
| `README.md` with overview, installation, configuration, usage, troubleshooting, contributing | `README.md` |
| `LICENSE` (permissive) and `CHANGELOG.md` | both at the root |
| Command files exist for every declared command | `commands/`; enforced by tests |
| Config template with documented options and defaults | `config-template.yml`, `config.defaults` in the manifest |
| No hardcoded secrets, validated inputs, trusted dependencies | PyYAML only (schema validation is built in); `$ARGUMENTS` never reaches a shell |
| Version bumped on every content change | Release workflow refuses a tag whose version differs from the manifest |

## Release

1. Bump `extension.version` in `extension.yml`, update `CHANGELOG.md`, and update `version` and `download_url` in `catalog.json` (the test suite checks they agree).
2. Tag and push:

   ```bash
   git tag vX.Y.Z && git push origin vX.Y.Z
   ```

3. The Release workflow runs the tests, builds `threatspec-vX.Y.Z.zip`, smoke-installs it with the Spec Kit CLI, publishes a GitHub Release whose notes include the archive's SHA-256, and files the community catalog update (next section).
4. Verify the two install paths the guide expects:

   ```bash
   specify extension add threatspec --from https://github.com/hupe1980/spec-kit-threatspec/archive/refs/tags/vX.Y.Z.zip
   specify extension add --dev /path/to/spec-kit-threatspec
   ```

## Submit to the community catalog

Spec Kit takes catalog additions and updates as issues filed with the [Extension Submission](https://github.com/github/spec-kit/issues/new?template=extension_submission.yml) form; its own workflow validates the issue and opens the pull request against `extensions/catalog.community.json`. Do not open that pull request yourself.

The release workflow files the issue on every tag, titled `[Extension]: Update ThreatSpec to vX.Y.Z`, with every form field filled from `catalog.json` and `extension.yml`, the proposed catalog entry, and the SHA-256 of the tag's source archive. It needs the repository secret `SPEC_KIT_CATALOG_TOKEN`: a classic token with `public_repo` of the maintainer's account (a fine-grained token cannot open issues in another owner's repository). Without the secret the job warns that the catalog still lists the previous version and prints how to file it by hand:

```bash
python3 .github/scripts/community_catalog.py issue-body catalog.json extension.yml --sha256 <sha256 of the tag's source zip>
python3 .github/scripts/community_catalog.py apply <spec-kit>/extensions/catalog.community.json catalog.json --sha256 <…>  # preview the catalog diff
```

The first prints the form as Markdown, one `### <field>` section per field; the second rewrites the entry in a local copy of the upstream catalog, keeping the fields upstream owns (`verified`, `downloads`, `stars`, `created_at`), so the diff shows exactly what the release changes. Before 0.5.0 nothing did this, and the community catalog listed 0.1.0 for months.

The community catalog is discovery-only. Users either copy the entry into a catalog they trust or use the `--from` URL.

## Self-hosted catalog

`catalog.json` is also a complete installable catalog. Teams can register it and install by name:

```bash
specify extension catalog add https://raw.githubusercontent.com/hupe1980/spec-kit-threatspec/main/catalog.json --name threatspec --install-allowed
specify extension add threatspec
```

Spec Kit ≥ 1.0.7 requires tag-pinned download URLs in catalogs, which is why `download_url` names a release tag rather than `main`.
