#!/usr/bin/env pwsh
# ThreatSpec wrapper: finds a Python runtime with PyYAML and runs the engine.
# Usage: ./threatspec.ps1 <subcommand> [args...]   (see scripts/python/threatspec.py --help)
#        ./threatspec.ps1 doctor                   (which runtime would run, and whether it can)
# Exit 69 (EX_UNAVAILABLE) means no runtime with PyYAML could be found or prepared. It never comes from
# the engine itself, so a host can tell "missing dependencies" from a failed check (1, 2) or converge (1, 3).
$ErrorActionPreference = "Stop"
$ExUnavailable = 69
$UvDeps = @("--with", "pyyaml>=6,<7")

$engine = Join-Path (Split-Path -Parent $PSScriptRoot) "python/threatspec.py"
if (-not (Test-Path $engine)) {
    [Console]::Error.WriteLine("threatspec: engine not found at $engine")
    exit $ExUnavailable
}

# Windows PowerShell 5.1 turns a native command's stderr into a terminating error under "Stop": the probes
# below expect failure, so they run with "Continue" (function scope only).
function Find-LocalPython {
    $ErrorActionPreference = "Continue"
    foreach ($py in @("python3", "python", "py")) {
        if (Get-Command $py -ErrorAction SilentlyContinue) {
            & $py -c "import yaml" 2>$null
            if ($LASTEXITCODE -eq 0) { return $py }
        }
    }
    return $null
}

function Write-PrepareHint {
    [Console]::Error.WriteLine("Prepare the environment once, then re-run:")
    [Console]::Error.WriteLine("  python -m pip install 'pyyaml>=6,<7'")
    [Console]::Error.WriteLine("or, while online, fill uv's cache so that UV_OFFLINE=1 works later:")
    [Console]::Error.WriteLine("  uv run --with 'pyyaml>=6,<7' python -c 'import yaml'")
}

function Test-UvYaml {
    $ErrorActionPreference = "Continue"
    $out = & uv run --quiet @UvDeps python -c "import yaml" 2>&1
    return @{ Ok = ($LASTEXITCODE -eq 0); Diag = (($out | Select-Object -Last 1) -as [string]) }
}

$offline = if ($env:UV_OFFLINE) { " offline" } else { "" }
$py = Find-LocalPython
$hasUv = [bool](Get-Command uv -ErrorAction SilentlyContinue)

if ($args.Count -gt 0 -and $args[0] -eq "doctor") {
    if ($py) {
        Write-Output "runtime: $((Get-Command $py).Source) with PyYAML $(& $py -c 'import yaml; print(yaml.__version__)')"
        & $py $engine --version
        exit 0
    }
    if ($hasUv) {
        $probe = Test-UvYaml
        if ($probe.Ok) {
            Write-Output "runtime: uv run $($UvDeps -join ' ')$offline"
            & uv run --quiet @UvDeps python $engine --version
            exit 0
        }
        Write-Output "runtime: none: uv could not provide PyYAML${offline}: $($probe.Diag)"
    } else {
        Write-Output "runtime: none: no python with PyYAML, and uv is not installed"
    }
    Write-PrepareHint
    exit $ExUnavailable
}

if ($py) {
    & $py $engine @args
    exit $LASTEXITCODE
}

if ($hasUv) {
    $probe = Test-UvYaml
    if (-not $probe.Ok) {
        [Console]::Error.WriteLine("threatspec: missing dependencies: no python with PyYAML, and uv could not provide it${offline}: $($probe.Diag)")
        Write-PrepareHint
        exit $ExUnavailable
    }
    & uv run --quiet @UvDeps python $engine @args
    exit $LASTEXITCODE
}

[Console]::Error.WriteLine("threatspec: missing dependencies: no python with PyYAML, and uv (https://docs.astral.sh/uv/) is not installed")
Write-PrepareHint
exit $ExUnavailable
