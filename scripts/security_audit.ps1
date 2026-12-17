$ErrorActionPreference = "Stop"

$python = Join-Path $PSScriptRoot "..\.venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $python)) {
    throw "Create the project virtual environment before running this audit."
}

& $python -m pip install --dry-run --require-hashes -r (Join-Path $PSScriptRoot "..\requirements.lock")
if ($LASTEXITCODE -ne 0) {
    throw "Hash-locked dependency verification failed."
}

& $python -m pip_audit -r (Join-Path $PSScriptRoot "..\requirements.lock")
if ($LASTEXITCODE -ne 0) {
    throw "Dependency vulnerability scanning failed or reported vulnerabilities."
}
