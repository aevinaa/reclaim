# RECLAIM on Windows

The step-by-step setup is in the [README](../README.md#local-profile--windows). This page covers what is specific to Windows.

## Isolation (residual risk RR16)

The local profile starts ten processes and a relay **as your Windows user**. Each service is given only its own secrets directory (`deploy\secrets\<service>`), and `reclaim` restricts each private file's ACL to your account (`icacls … /inheritance:r /grant:r <you>:F`) and refuses to start a service whose key file other accounts can read. But because all services run as one user, a process running as you could read every service's keys. This is weaker than the container profile, where each service sees only its own mount. Use the Compose profile (Docker Desktop) when that matters.

If a start fails with a permissions error on a key file, the file's ACL was changed (for example by copying the folder). Fix it for one file with:

```powershell
icacls deploy\secrets\peer-1\identity.key /inheritance:r /grant:r "$($env:USERNAME):F"
```

## Ports and the firewall

Everything listens on `127.0.0.1` only: gateway 8443, coordinator 9100, peer HTTP 9201–9205, peer libp2p 9301–9305, ledger 9400, payment-api 9500, normal-iam 9600, relay control 20999, relay links 21000–22100. If Windows Defender Firewall asks about `phoenix.exe` or `reclaim.exe`, you can deny both public and private networks; loopback traffic is not affected.

Check for port conflicts before starting:

```powershell
Get-NetTCPConnection -State Listen | Where-Object LocalPort -in 8443,9100,9400,9500,9600,20999 | Select LocalPort,OwningProcess
```

## The console certificate

`reclaim init` creates a private console CA (`deploy\public\console-ca.crt`). To avoid the browser warning, import it for your user only:

```powershell
Import-Certificate -FilePath deploy\public\console-ca.crt -CertStoreLocation Cert:\CurrentUser\Root
```

Remove it again with `certmgr.msc` → *Trusted Root Certification Authorities* → *RECLAIM console CA* when you no longer use this deployment.

## Signing on Windows

`reclaim.exe sign sign` must run in an interactive console window (PowerShell, Windows Terminal or cmd). It refuses redirected or piped input on purpose. Paste the request block with right-click or Ctrl+V; the passphrase is not echoed.

## Processes, logs and stopping

```powershell
.\bin\reclaim.exe local status --dir deploy      # pid and state of every service
Get-Content deploy\logs\coordinator.log -Wait    # follow one log
powershell -File scripts\stop-local.ps1          # stop everything
```

`reclaim fault kill peer-3 --dir deploy` terminates the real peer process; `reclaim fault start peer-3 --dir deploy` starts it again with its persisted state.

## Memory (checklist Y3)

Measure while the scenario runs:

```powershell
Get-Process phoenix | Measure-Object WorkingSet64 -Sum | ForEach-Object { "{0:N0} MB" -f ($_.Sum / 1MB) }
```

Please record the number in the completion report's Y3 row when you run it.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `missing go.sum entry for module providing package github.com/open-policy-agent/opa/...` | Run `go mod tidy` in `backend\` once (needs network). |
| `go: go.mod requires go >= 1.26.6` | Install Go 1.26.6 and open a new terminal. |
| Payment test: credential refused, evidence mismatch | You rebuilt `phoenix.exe` after creating the capsule. Create a new capsule (`reclaim ea capsule create …`). |
| Login: "too many failed attempts" | Lockout for 15 minutes (per account and per client address). |
| Peer Network shows fewer than 5 peers | `reclaim local status`; read `deploy\logs\peer-N.log`. A peer that sees a newer manifest it has not loaded refuses to vote until it reloads (within 5 s). |
