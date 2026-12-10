$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$binary = [IO.Path]::GetFullPath((Join-Path $projectRoot 'bin\phoenix.exe'))
# Match the executable's exact absolute path; never stop unrelated Phoenix processes.
$owned = @(Get-Process -Name phoenix -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $binary })
foreach ($service in $owned) {
    Stop-Process -Id $service.Id -ErrorAction Stop
    if (-not $service.WaitForExit(5000)) { throw "Backend PID $($service.Id) did not stop." }
}
Write-Output "Stopped $($owned.Count) local backend processes. In-memory demo state is discarded."
