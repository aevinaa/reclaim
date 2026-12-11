# RECLAIM local profile (Windows, no Docker). Run from the repository root:
#   powershell -ExecutionPolicy Bypass -File scripts\start-local.ps1 [-Lab]
param([switch]$Lab)
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
New-Item -ItemType Directory -Force -Path bin | Out-Null
Push-Location backend
# First build after cloning: record go.sum entries for every module (needs network).
if (-not (Select-String -Path go.sum -Pattern 'open-policy-agent/opa' -Quiet)) {
  go mod tidy
  if ($LASTEXITCODE -ne 0) { Pop-Location; throw 'go mod tidy failed (network access to proxy.golang.org is needed once)' }
}
$tags = $env:RECLAIM_BUILD_TAGS
go build -tags "$tags" -trimpath -buildvcs=false -ldflags="-buildid=" -o ..\bin\ .\cmd\phoenix .\cmd\reclaim
if ($LASTEXITCODE -ne 0) { Pop-Location; throw 'go build failed' }
Pop-Location
if (-not (Test-Path frontend\dist\index.html)) {
  Push-Location frontend; npm ci; if ($LASTEXITCODE -ne 0) { throw 'npm ci failed' }; npm run build; if ($LASTEXITCODE -ne 0) { throw 'npm run build failed' }; Pop-Location
}
if (-not (Test-Path deploy\secrets)) {
  .\bin\reclaim.exe init --dir deploy --policy backend\policy
  if ($LASTEXITCODE -ne 0) { throw 'reclaim init failed' }
  Write-Host ''
  Write-Host 'Enrol operators before logging in - see README.md "First-time setup".'
}
$args2 = @('local','up','--dir','deploy','--bin','bin\phoenix.exe','--policy','backend\policy','--console','frontend\dist')
if ($Lab) { $args2 += '--lab' }
.\bin\reclaim.exe @args2
