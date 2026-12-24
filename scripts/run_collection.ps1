# Planned collection for the Windows Task Scheduler: sources due only, under
# the database write lock, log in logs\collection_*.log. See DEPLOYMENT.md.
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\run_collection.ps1 [--dry-run]
# Exit codes: 0 done or nothing due, 1 run failed, 3 write lock taken,
# 4 a source failed, 5 no usable Python. Keys are read from config\.env.local
# by the script and never shown.
#
# Interpreter, first that runs and imports the project's dependencies:
# ASIF_PYTHON, .venv\Scripts\python.exe, the "py -3" launcher, python3,
# python. The Microsoft Store shortcuts (WindowsApps) are skipped.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root
$check = 'import sys, requests, dotenv; sys.exit(0 if sys.version_info >= (3, 9) else 1)'
$tried = @()

function Test-Interpreter([string]$exe, [string[]]$pre) {
    $script:tried += (@($exe) + $pre) -join ' '
    try {
        & $exe @pre -c $check *> $null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    }
}

function Find-Command([string]$name) {
    $cmd = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue |
        Where-Object { $_.Source -notmatch '\\WindowsApps\\' } | Select-Object -First 1
    if ($cmd) { return $cmd.Source }
    return $null
}

$py = $null
$pre = @()
if ($env:ASIF_PYTHON) {
    if (Test-Interpreter $env:ASIF_PYTHON @()) { $py = $env:ASIF_PYTHON }
} else {
    $venv = Join-Path $root '.venv\Scripts\python.exe'
    if ((Test-Path -LiteralPath $venv) -and (Test-Interpreter $venv @())) { $py = $venv }
    if (-not $py) {
        $launcher = Find-Command 'py'
        if ($launcher -and (Test-Interpreter $launcher @('-3'))) { $py = $launcher; $pre = @('-3') }
    }
    if (-not $py) {
        foreach ($name in 'python3', 'python') {
            $exe = Find-Command $name
            if ($exe -and (Test-Interpreter $exe @())) { $py = $exe; break }
        }
    }
}

if (-not $py) {
    [Console]::Error.WriteLine("STOPPED (exit 5): no usable Python found (tried: $($tried -join '; ')).")
    [Console]::Error.WriteLine("Each must run and import requests and dotenv. Create the project environment:")
    [Console]::Error.WriteLine("  python -m venv .venv; .venv\Scripts\python.exe -m pip install -r requirements.txt")
    [Console]::Error.WriteLine("or set ASIF_PYTHON to the full path of an interpreter that has them.")
    exit 5
}

$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
& $py @pre (Join-Path $root 'scripts\run_collection.py') @args
exit $LASTEXITCODE
