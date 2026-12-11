# Verify a downloaded RECLAIM release (Windows 10/11; OpenSSH client is built in).
# Run in the download directory:
#   powershell -ExecutionPolicy Bypass -File release-verify.ps1 -Signers allowed_signers
param([Parameter(Mandatory = $true)][string]$Signers)
$ErrorActionPreference = 'Stop'
Get-Content -Raw SHA256SUMS | ssh-keygen -Y verify -f $Signers -I release@reclaim -n reclaim-release -s SHA256SUMS.sig
if ($LASTEXITCODE -ne 0) { throw 'SIGNATURE VERIFICATION FAILED - do not use these files' }
$bad = 0
foreach ($line in Get-Content SHA256SUMS) {
  $parts = $line -split '\s+', 2
  $file = $parts[1].TrimStart('*')
  if (-not (Test-Path $file)) { continue }
  $h = (Get-FileHash -Algorithm SHA256 $file).Hash.ToLower()
  if ($h -ne $parts[0]) { Write-Host "MISMATCH $file"; $bad++ } else { Write-Host "OK       $file" }
}
if ($bad -gt 0) { throw "$bad file(s) do not match SHA256SUMS" }
Write-Host 'OK: signature good and every downloaded file matches SHA256SUMS.'
ssh-keygen -lf $Signers
