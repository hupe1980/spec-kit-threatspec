#!/usr/bin/env bash
# ThreatSpec wrapper: finds a Python runtime with PyYAML and runs the engine.
# Usage: threatspec.sh <subcommand> [args...]   (see scripts/python/threatspec.py --help)
#        threatspec.sh doctor                   (which runtime would run, and whether it can)
# Exit 69 (EX_UNAVAILABLE) means no runtime with PyYAML could be found or prepared. It never comes from
# the engine itself, so a host can tell "missing dependencies" from a failed check (1, 2) or converge (1, 3).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENGINE="$SCRIPT_DIR/../python/threatspec.py"
EX_UNAVAILABLE=69
UV_DEPS=(--with 'pyyaml>=6,<7')

if [[ ! -f "$ENGINE" ]]; then
  echo "threatspec: engine not found at $ENGINE" >&2
  exit "$EX_UNAVAILABLE"
fi

local_python() {
  local py
  for py in python3 python; do
    if command -v "$py" >/dev/null 2>&1 && "$py" -c "import yaml" >/dev/null 2>&1; then
      echo "$py"
      return 0
    fi
  done
  return 1
}

prepare_hint() {
  cat >&2 <<'EOF'
Prepare the environment once, then re-run:
  python3 -m pip install 'pyyaml>=6,<7'
or, while online, fill uv's cache so that UV_OFFLINE=1 works later:
  uv run --with 'pyyaml>=6,<7' python -c 'import yaml'
EOF
}

missing() {
  echo "threatspec: missing dependencies: $1" >&2
  prepare_hint
  exit "$EX_UNAVAILABLE"
}

if [[ "${1:-}" == "doctor" ]]; then
  status=0
  if py="$(local_python)"; then
    echo "runtime: $(command -v "$py") with PyYAML $("$py" -c 'import yaml; print(yaml.__version__)')"
    "$py" "$ENGINE" --version
  elif command -v uv >/dev/null 2>&1; then
    if diag="$(uv run --quiet "${UV_DEPS[@]}" python -c 'import yaml' 2>&1)"; then
      echo "runtime: uv run ${UV_DEPS[*]} ($(command -v uv)${UV_OFFLINE:+, offline})"
      uv run --quiet "${UV_DEPS[@]}" python "$ENGINE" --version
    else
      echo "runtime: none: uv could not provide PyYAML${UV_OFFLINE:+ offline}: $(printf '%s' "$diag" | tail -n 1)"
      prepare_hint
      status=$EX_UNAVAILABLE
    fi
  else
    echo "runtime: none: no python3 with PyYAML, and uv is not installed"
    prepare_hint
    status=$EX_UNAVAILABLE
  fi
  exit "$status"
fi

# 1. A python3 that already has PyYAML
if py="$(local_python)"; then
  exec "$py" "$ENGINE" "$@"
fi

# 2. uv with an ephemeral PyYAML. The preflight separates "uv cannot resolve PyYAML" (offline, empty cache)
#    from an engine run that fails.
if command -v uv >/dev/null 2>&1; then
  if ! diag="$(uv run --quiet "${UV_DEPS[@]}" python -c 'import yaml' 2>&1)"; then
    missing "no python3 with PyYAML, and uv could not provide it${UV_OFFLINE:+ offline}: $(printf '%s' "$diag" | tail -n 1)"
  fi
  exec uv run --quiet "${UV_DEPS[@]}" python "$ENGINE" "$@"
fi

missing "no python3 with PyYAML, and uv (https://docs.astral.sh/uv/) is not installed"
