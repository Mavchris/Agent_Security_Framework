# Planned collection for the Windows Task Scheduler: sources due only, under
# the database write lock, log in logs\collection_*.log. See DEPLOYMENT.md.
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\run_collection.ps1 [--dry-run]
# Exit codes: 0 done or nothing due, 1 run failed, 3 write lock taken,
# 4 a source failed. Keys are read from config\.env.local by the script and
# never shown. ASIF_PYTHON chooses the interpreter (default: .venv, then python).
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root
if ($env:ASIF_PYTHON) {
    $py = $env:ASIF_PYTHON
} elseif (Test-Path -LiteralPath (Join-Path $root '.venv\Scripts\python.exe')) {
    $py = Join-Path $root '.venv\Scripts\python.exe'
} else {
    $py = 'python'
}
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
& $py (Join-Path $root 'scripts\run_collection.py') @args
exit $LASTEXITCODE
