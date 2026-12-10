param(
    [switch]$SkipBuild,
    [switch]$Restart,
    [switch]$WithoutAnalyst,
    [switch]$DisableLab,
    [string]$OllamaUrl = $env:OLLAMA_URL,
    [string]$OllamaModel = $env:OLLAMA_MODEL
)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$binary = Join-Path $projectRoot 'bin\phoenix.exe'
$logDir = Join-Path $projectRoot 'logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $projectRoot 'bin') | Out-Null
if (-not $OllamaUrl) { $OllamaUrl = 'http://127.0.0.1:11434' }
if (-not $OllamaModel) { $OllamaModel = 'llama3.2:3b' }
if ($WithoutAnalyst) { $OllamaUrl = '' } else {
    try { $available = Invoke-RestMethod -Uri "$($OllamaUrl.TrimEnd('/'))/api/tags" -TimeoutSec 5 } catch {
        throw 'Ollama is unavailable. Start Ollama first, or use -WithoutAnalyst for an explicit demo without AI.'
    }
    if ($OllamaModel -notin @($available.models.name)) { throw "Ollama model '$OllamaModel' is missing. Run: ollama pull $OllamaModel" }
}
if ($Restart) { & (Join-Path $PSScriptRoot 'stop-local.ps1') }
$ports = @(8200,8201,8202,8203,8211,8212,8213,8214,8215,8311,8312,8313,8314,8315)
foreach ($port in $ports) {
    $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $port)
    try { $listener.Start() } catch { throw "Port $port is occupied. Use -Restart to restart this project's backend, or stop the conflicting service." } finally { $listener.Stop() }
}
if (-not $SkipBuild) {
    Push-Location $projectRoot
    try {
        $go = Join-Path $projectRoot '.tools\go\bin\go.exe'
        if (-not (Test-Path $go)) { $go = 'go' }
        & $go build -trimpath -o $binary ./cmd/phoenix
        if ($LASTEXITCODE -ne 0) { throw 'Backend build failed.' }
    } finally { Pop-Location }
}

function Start-ServiceProcess([string]$name, [hashtable]$settings) {
    $prior = @{}
    foreach ($key in $settings.Keys) {
        $prior[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
        [Environment]::SetEnvironmentVariable($key, $settings[$key], 'Process')
    }
    try {
        $process = Start-Process -FilePath $binary -WorkingDirectory $projectRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $logDir "$name.out.log") -RedirectStandardError (Join-Path $logDir "$name.err.log")
        Write-Output "$name started (PID $($process.Id))"
    } finally {
        foreach ($key in $settings.Keys) { [Environment]::SetEnvironmentVariable($key, $prior[$key], 'Process') }
    }
}

Start-ServiceProcess 'normal-iam' @{PHOENIX_MODE='normal-iam'; LISTEN_ADDR='127.0.0.1:8201'}
Start-ServiceProcess 'ledger' @{PHOENIX_MODE='ledger'; LISTEN_ADDR='127.0.0.1:8203'; COORDINATOR_URL='http://127.0.0.1:8200'; DATABASE_URL=''}
Start-ServiceProcess 'coordinator' @{
    PHOENIX_MODE='coordinator'; LISTEN_ADDR='127.0.0.1:8200'; PHOENIX_QUORUM='3'
    OLLAMA_URL=$OllamaUrl; OLLAMA_MODEL=$OllamaModel
    IAM_URL='http://127.0.0.1:8201'; PAYMENT_URL='http://127.0.0.1:8202'; OPA_URL='embedded'
    PEER_1_URL='http://127.0.0.1:8211'; PEER_2_URL='http://127.0.0.1:8212'; PEER_3_URL='http://127.0.0.1:8213'; PEER_4_URL='http://127.0.0.1:8214'; PEER_5_URL='http://127.0.0.1:8215'
}
Start-ServiceProcess 'payment' @{PHOENIX_MODE='payment'; LISTEN_ADDR='127.0.0.1:8202'; IAM_URL='http://127.0.0.1:8201'; COORDINATOR_URL='http://127.0.0.1:8200'; LEDGER_URL='http://127.0.0.1:8203'}
$seeds = @('zjPGJV_-bBTE1wymZYSDdnxRmQu5p2Rtgv4VzWImvYQ','017E1LFgoFXPaBlBvJi7uJ324Orp_kIXJpD6z1395Ms','PJr_bVnAvcbZbLa9t2122YKa99gkGIIwLKaZ3CxQnEU','mAoXdyB47y-RP9JCnhVRBg6z12Gb7mkH77bjZ7HeQh4','skhC3GlydSKgcC4B8s__8ITTms4ESpj0j8VpSsGlGa0')
$meshIDs = @('12D3KooWSvNFjhdSA4GVZRKActRN4ERSQmezYTbK3SsQ5sBLbfqd','12D3KooWEFvVvVhjCaz3MvyWxCcXwVXaCcAg4EF1VTueGVhjiEy9','12D3KooWGPuTXnvEfEihmxhAzLcL5gpYnSEEdRrzyjosdZArCfnF','12D3KooWRMeQZwEofP4cG9azefyKbDMMR7DbMTYp9f9C5neRCunG','12D3KooWRSsPDE753qQ9uLRLbDmwDes6N48kAita3kViYPYqaoMb')
$bootstrap = (1..5 | ForEach-Object { "/ip4/127.0.0.1/tcp/$(8310+$_)/p2p/$($meshIDs[$_-1])" }) -join ','
for ($i=1; $i -le 5; $i++) {
    Start-ServiceProcess "peer-$i" @{PHOENIX_MODE='peer'; LISTEN_ADDR="127.0.0.1:$(8210+$i)"; COORDINATOR_URL='http://127.0.0.1:8200'; PEER_ID="peer-$i"; PEER_PRIVATE_SEED_B64=$seeds[$i-1]; MESH_LISTEN_ADDR="/ip4/127.0.0.1/tcp/$(8310+$i)"; MESH_BOOTSTRAP=$bootstrap; MESH_MDNS_ENABLED='false'; MESH_ADVERTISE_ADDRS=''; PHOENIX_LAB=([string](-not $DisableLab)).ToLowerInvariant()}
}
if ($WithoutAnalyst) { Write-Output 'AI analyst explicitly disabled.' } else { Write-Output "AI analyst: $OllamaModel at $OllamaUrl" }
Write-Output 'Local backend uses an in-memory ledger and embedded policy. Compose provides PostgreSQL and OPA.'
Write-Output 'Dashboard: run scripts/start-dashboard.ps1 in another terminal.'
