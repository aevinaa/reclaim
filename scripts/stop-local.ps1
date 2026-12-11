$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
.\bin\reclaim.exe local down --dir deploy
