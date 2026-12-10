param([switch]$ExerciseRecovery, [switch]$RequireAnalyst)
$ErrorActionPreference = 'Stop'
$coord = 'http://127.0.0.1:8200'
$payment = 'http://127.0.0.1:8202'
function Request([string]$uri, [string]$method = 'POST', $body = $null) {
    try {
        $reply = Invoke-WebRequest -UseBasicParsing -Method $method -Uri $uri -ContentType 'application/json' -Body $(if ($method -ne 'GET') { ConvertTo-Json -InputObject $body -Depth 5 }) -TimeoutSec 15
        return @{ Status = [int]$reply.StatusCode; Body = ($reply.Content | ConvertFrom-Json) }
    } catch {
        if (-not $_.Exception.Response) { throw }
        return @{ Status = [int]$_.Exception.Response.StatusCode; Body = $null }
    }
}
function Expect($reply, [int]$status, [string]$label) {
    if ($reply.Status -ne $status) { throw "$label returned HTTP $($reply.Status), expected $status" }
    Write-Output "PASS $label"
}
function Wait-State([scriptblock]$condition, [string]$label, [int]$seconds = 20) {
    $deadline = (Get-Date).AddSeconds($seconds)
    do {
        $snapshot = Invoke-RestMethod "$coord/api/state" -TimeoutSec 15
        if (& $condition $snapshot) { return $snapshot }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    throw "Timed out waiting for $label. Analyst: $($snapshot.analyst.status); $($snapshot.analyst.error)"
}
$state = Wait-State { param($s) @($s.peers | Where-Object status -eq 'VERIFIED').Count -eq 5 -and @($s.mesh_links).Count -eq 10 -and $s.capsules[0].status -eq 'KNOWN_GOOD' } 'five connected peers and witnessed capsule'
Write-Output 'PASS five verified peers, ten links, known-good capsule'
$page = Invoke-WebRequest -UseBasicParsing 'http://127.0.0.1:3000' -TimeoutSec 15
if ($page.StatusCode -ne 200 -or -not $page.Content.Contains('PhoenixMesh')) { throw 'Dashboard is unavailable' }
Write-Output 'PASS dashboard HTTP response'
if ($RequireAnalyst) {
    $state = Wait-State { param($s) $s.analyst.status -eq 'READY' -and -not $s.analyst.stale -and @($s.analyst.assessments).Count -eq 5 } 'live AI assessments' 150
    Write-Output "PASS live $($state.analyst.model) analysis for all five peers"
}
if (-not $ExerciseRecovery) { return }
$autoWasEnabled = $state.automation.enabled
try {
    Expect (Request "$coord/api/actions/reset") 200 'initial demo reset'
    if ($autoWasEnabled) { Expect (Request "$coord/api/autonomy/toggle") 200 'pause automatic recovery for threshold proof' }
    $null = Wait-State { param($s) @($s.peers | Where-Object status -eq 'VERIFIED').Count -eq 5 } 'fresh peer proofs'
    $normal = Request "$payment/api/pay"
    Expect $normal 201 'normal payment'
    if ($normal.Body.identity_source -ne 'NORMAL_IAM') { throw 'Normal IAM was not used' }
    Expect (Request "$coord/api/actions/compromise-iam") 200 'withdraw primary trust'
    Expect (Request "$payment/admin/reset") 200 'clear cached demo identity'
    Expect (Request "$payment/api/pay") 503 'deny payment without a usable issuer'
    Expect (Request "$coord/api/recovery/declare") 201 'declare recovery'
    Expect (Request "$coord/api/recovery/vote/peer-1") 200 'first independent vote'
    Expect (Request "$coord/api/recovery/vote/peer-2") 200 'second independent vote'
    Expect (Request "$payment/api/pay") 503 'deny 2-of-5 recovery'
    Expect (Request "$coord/api/actions/replay-old-vote") 200 'block captured vote replay'
    Expect (Request "$coord/api/actions/rogue-peer") 200 'block unknown signed peer'
    Expect (Request "$coord/api/recovery/vote/peer-3") 200 'third independent vote'
    $recovered = Request "$payment/api/pay"
    Expect $recovered 201 'payment during IAM compromise'
    if ($recovered.Body.identity_source -ne 'RECOVERY_EPOCH') { throw 'Recovery identity was not used' }
    $excess = @{ workload_id='payment-api'; image_digest='sha256:demo-payment-v1'; config_hash='sha256:payment-config-v1'; audience='ledger-service'; permissions=@('iam:admin') }
    Expect (Request "$coord/api/credentials" 'POST' $excess) 403 'deny privileged credential request'
    Expect (Request "$coord/api/actions/tamper-workload") 200 'alter demo workload evidence'
    Expect (Request "$payment/api/pay") 503 'deny tampered workload'
    Expect (Request "$payment/admin/reset") 200 'restore demo workload evidence'
    foreach ($i in 3..5) { Expect (Request "http://127.0.0.1:$(8210+$i)/admin/offline") 200 "partition peer-$i" }
    $null = Wait-State { param($s) $s.security_level -eq 'SAFE_MODE' } 'safe mode'
    Expect (Request "$payment/api/pay") 503 'block new issuance without quorum'
    foreach ($i in 3..5) { Expect (Request "http://127.0.0.1:$(8210+$i)/admin/online") 200 "restore peer-$i" }
    $null = Wait-State { param($s) $s.epoch.status -eq 'ACTIVE' } 'restored quorum'
    Expect (Request "$payment/api/pay") 201 'recover after partition'
    Expect (Request "$coord/api/actions/burn-epoch") 200 'burn recovery issuer'
    $burned = Request "$payment/api/pay"
    if ($burned.Status -eq 201) { throw 'Burned credential accepted' }
    Write-Output 'PASS ledger rejects burned recovery identity'
    Expect (Request "$coord/api/lab/equivocate/peer-1") 200 'inject real contradictory signatures'
    $null = Wait-State { param($s) @($s.peers | Where-Object { $_.id -eq 'peer-1' -and $_.status -eq 'QUARANTINED' }).Count -eq 1 } 'automatic quarantine'
    if ($RequireAnalyst) {
        $null = Wait-State { param($s) $s.analyst.status -eq 'READY' -and -not $s.analyst.stale -and @($s.analyst.assessments | Where-Object { $_.peer_id -eq 'peer-1' -and $_.classification -eq 'COMPROMISE_EVIDENCE' }).Count -eq 1 } 'AI explanation of verified equivocation' 150
        Write-Output 'PASS AI assessment reflects verified equivocation'
    }
    $audit = Request "$coord/api/audit/verify"
    Expect $audit 200 'audit verification'
    if (-not $audit.Body.valid) { throw 'Audit chain invalid' }
} finally {
    Expect (Request "$coord/api/actions/reset") 200 'restore healthy demo'
    $current = Invoke-RestMethod "$coord/api/state"
    if ($current.automation.enabled -ne $autoWasEnabled) { Expect (Request "$coord/api/autonomy/toggle") 200 'restore original automation setting' }
}
$null = Wait-State { param($s) @($s.peers | Where-Object status -eq 'VERIFIED').Count -eq 5 -and @($s.mesh_links).Count -eq 10 } 'restored peer mesh'
if ($RequireAnalyst) { $null = Wait-State { param($s) $s.analyst.status -eq 'READY' -and -not $s.analyst.stale -and @($s.analyst.assessments | Where-Object classification -eq 'TRUSTED_FOR_PARTICIPATION').Count -eq 5 } 'restored healthy AI assessments' 150 }
Write-Output 'PASS complete local recovery flow; demo left healthy'
