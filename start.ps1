$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$FrontendDist = Join-Path $Root "frontend\dist\index.html"

if (-not (Test-Path $FrontendDist)) {
    Write-Host "Building frontend bundle..." -ForegroundColor Cyan
    Push-Location (Join-Path $Root "frontend")
    if (-not (Test-Path "node_modules")) {
        npm install --no-audit --no-fund
    }
    npm run build
    Pop-Location
}

Write-Host ""
Write-Host "  =============================================" -ForegroundColor Green
Write-Host "   IntentLock Control Plane + NovaPay Target   " -ForegroundColor Green
Write-Host "   Open: http://127.0.0.1:8000                 " -ForegroundColor Green
Write-Host "   API Docs: http://127.0.0.1:8000/docs        " -ForegroundColor Cyan
Write-Host "  =============================================" -ForegroundColor Green
Write-Host ""

Set-Location (Join-Path $Root "backend")
python -m uvicorn main:app --host 127.0.0.1 --port 8000
