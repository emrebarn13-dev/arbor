param([string]$Python = (Join-Path $PSScriptRoot '.venv\Scripts\python.exe'))
$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $Python)) { throw 'Create .venv and install backend requirements first, or pass -Python with an absolute Python executable path. See README.md.' }
$Python = (Resolve-Path -LiteralPath $Python).Path
$dataDirectory = Join-Path $PSScriptRoot 'backend\data'
New-Item -ItemType Directory -Force -Path $dataDirectory | Out-Null
$backendProcess = Start-Process -FilePath $Python -ArgumentList @('-m','uvicorn','app.main:app','--host','127.0.0.1','--port','8000') -WorkingDirectory (Join-Path $PSScriptRoot 'backend') -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $dataDirectory 'server.log') -RedirectStandardError (Join-Path $dataDirectory 'server-error.log')
try {
    Write-Host 'Arbor: frontend http://127.0.0.1:3000 | API http://127.0.0.1:8000'
    Write-Host 'Press Ctrl+C to stop. Scanner installation guidance is in Settings.'
    Push-Location (Join-Path $PSScriptRoot 'frontend')
    try { & npm.cmd run start } finally { Pop-Location }
} finally {
    if (-not $backendProcess.HasExited) { Stop-Process -Id $backendProcess.Id }
}
