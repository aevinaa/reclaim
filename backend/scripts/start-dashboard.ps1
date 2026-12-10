$ErrorActionPreference = 'Stop'
$env:NEXT_PUBLIC_COORDINATOR_URL = 'http://127.0.0.1:8200'
$env:NEXT_PUBLIC_PAYMENT_URL = 'http://127.0.0.1:8202'
Set-Location (Join-Path (Split-Path -Parent $PSScriptRoot) 'dashboard')
npm.cmd run dev -- --hostname 127.0.0.1
