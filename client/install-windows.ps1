<#
  RemotePower — Windows agent installer.

  Installs the Windows agent (remotepower-agent-win.py), enrolls it, and keeps it
  running: as a Windows service when pywin32 installs, otherwise as a scheduled
  task that runs as SYSTEM at boot. The agent needs Python 3.8 or later. When none
  is on PATH the script installs a machine-wide Python 3.12 (winget first, then the
  installer from python.org, which must carry the Python Software Foundation's
  signature). The agent is stdlib-only; psutil is optional but recommended for the
  full metric set, and pip installs it and pywin32 when it can.

  The agent is used from beside this script if present; otherwise it is
  downloaded from the server (and its checksum verified) — so this script works
  standalone. The smoothest path is the one-liner from "Hosts → Enroll host →
  Quick install command"; this script is the scripted / offline equivalent.

  Run from an ELEVATED PowerShell:
    .\install-windows.ps1 -Server https://rp.example.com -Token <enrollment-token> [-Name MyHost]
    .\install-windows.ps1 -Server https://rp.example.com -Pin 123456
    .\install-windows.ps1 -Uninstall

  Self-signed-CA server: pass -CaFingerprint (printed by tools/gen-ca.sh) so the
  agent trusts your internal CA. The CA is fetched over HTTP and verified against
  the fingerprint before it is trusted.
    .\install-windows.ps1 -Server https://rp.internal -Token <t> -CaFingerprint AA:BB:..
#>
param(
  [string] $Server,
  [string] $Pin,
  [string] $Token,
  [string] $Name = $env:COMPUTERNAME,
  [string] $CaFingerprint,
  [string] $Ca,
  [switch] $Uninstall
)

$ErrorActionPreference = 'Stop'

function Assert-Admin {
  $admin = ([Security.Principal.WindowsPrincipal] `
    [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
      [Security.Principal.WindowsBuiltinRole]::Administrator)
  if (-not $admin) {
    throw 'This installer must run as Administrator. Open PowerShell as Administrator (Win+X -> Terminal (Admin)) and re-run.'
  }
}

$installDir = Join-Path $env:ProgramFiles 'RemotePower'
$dataDir    = Join-Path $env:ProgramData 'RemotePower'
$agent      = Join-Path $installDir 'remotepower-agent-win.py'

# ── Uninstall ────────────────────────────────────────────────────────────────
if ($Uninstall) {
  Assert-Admin
  Write-Host 'Uninstalling the RemotePower Windows agent ...'
  # Remove BOTH persistence mechanisms — a host may run the service (default) or
  # the scheduled-task fallback.
  Stop-Service RemotePowerAgent -ErrorAction SilentlyContinue
  sc.exe stop   RemotePowerAgent 2>$null | Out-Null
  sc.exe delete RemotePowerAgent 2>$null | Out-Null
  schtasks /end    /tn RemotePowerAgent 2>$null | Out-Null
  schtasks /delete /tn RemotePowerAgent /f 2>$null | Out-Null
  Remove-Item $installDir -Recurse -Force -ErrorAction SilentlyContinue
  Remove-Item $dataDir -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host 'Uninstalled (service, task, files and data removed). Remove the host from the dashboard to stop tracking it.' -ForegroundColor Green
  return
}

Assert-Admin
if (-not $Server) { throw 'Provide -Server https://<your-remotepower>' }
if (-not $Pin -and -not $Token) { throw 'Provide -Token (from "Enroll host") or -Pin' }

function Install-PythonIfMissing {
  if (Get-Command python -ErrorAction SilentlyContinue) { return }
  Write-Host 'Python not found - installing it automatically ...'
  $refresh = {
    $env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' +
                [Environment]::GetEnvironmentVariable('Path','User')
  }
  if (Get-Command winget -ErrorAction SilentlyContinue) {
    try {
      & winget install -e --id Python.Python.3.12 --silent --scope machine `
        --accept-source-agreements --accept-package-agreements | Out-Null
    } catch {}
    & $refresh
    if (Get-Command python -ErrorAction SilentlyContinue) { Write-Host 'Python installed (winget).' -ForegroundColor Green; return }
  }
  # 3.12.10 is the last 3.12 release python.org built a Windows installer for (3.12.11 and later are source only), and the one winget installs above. 3.12.7 carried the
  # security fixes of three later releases. The installer's signature is checked below before it is run.
  $ver = '3.12.10'
  $exe = Join-Path $env:TEMP "python-$ver-amd64.exe"
  Write-Host "Downloading Python $ver ..."
  Invoke-WebRequest -Uri "https://www.python.org/ftp/python/$ver/python-$ver-amd64.exe" -OutFile $exe -UseBasicParsing
  # 7.4.9: the installer is run elevated, so it is checked first: it must carry a valid signature from the Python Software Foundation.
  $sig = Get-AuthenticodeSignature -FilePath $exe
  if ($sig.Status -ne 'Valid' -or $null -eq $sig.SignerCertificate -or $sig.SignerCertificate.Subject -notmatch 'Python Software Foundation') {
    Remove-Item $exe -Force -ErrorAction SilentlyContinue
    throw "The downloaded Python installer is not signed by the Python Software Foundation (signature: $($sig.Status)) - refusing to run it. Install Python from https://www.python.org/downloads/ and re-run."
  }
  Start-Process -FilePath $exe -ArgumentList '/quiet','InstallAllUsers=1','PrependPath=1','Include_pip=1' -Wait
  Remove-Item $exe -Force -ErrorAction SilentlyContinue
  & $refresh
  if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    throw 'Automatic Python install failed. Install it from https://www.python.org/downloads/ (tick "Add python.exe to PATH") and re-run.'
  }
  Write-Host 'Python installed.' -ForegroundColor Green
}
Install-PythonIfMissing

# 8.0.2: the data folder must be ours. A standard user may create a folder under %ProgramData% before the first install and then owns it, and an owner can always give itself access again
# (WRITE_DAC), whatever the ACL says after this script has run icacls. The agent runs as SYSTEM and reads its server address, its CA and its keys from this folder, so a folder that someone else
# owns decides what the agent trusts. A folder that exists is taken only when its owner is SYSTEM, the Administrators group, a service, a member of the Administrators group, or the
# administrator who runs this (a re-install); a link is never taken. Otherwise the install stops and says what to do, before anything is written.
function Test-RpOwnerTrusted([string]$Sid) {
  if (@('S-1-5-18', 'S-1-5-32-544') -contains $Sid -or $Sid -like 'S-1-5-80-*') { return $true }
  if ($Sid -eq [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) { return $true }
  try {
    $members = Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { $_.SID.Value }
    return ($members -contains $Sid)
  } catch { return $false }
}
if (Test-Path -LiteralPath $dataDir) {
  $existing = Get-Item -LiteralPath $dataDir -Force
  if ($existing.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw "$dataDir is a link or a junction. Remove it and run this again: the agent must not read its settings from somewhere else."
  }
  $ownerSid = (Get-Acl -LiteralPath $dataDir).GetOwner([Security.Principal.SecurityIdentifier]).Value
  if (-not (Test-RpOwnerTrusted $ownerSid)) {
    throw "The folder $dataDir already exists and is owned by $ownerSid, who is not an administrator. Its owner can change what the agent trusts (the server address, the CA, the keys). Delete the folder as an administrator, or take ownership of it and check what is in it, then run this again."
  }
}

New-Item -ItemType Directory -Force -Path $installDir, $dataDir | Out-Null

# 7.5.0: lock the data folder down before anything is written into it. A new folder under %ProgramData% lets every local user
# create files in it, and the agent restricted it only when it first saved its credentials, after the CA, the agent file and pip
# had been through it. The same SIDs the agent uses (SYSTEM and Administrators), so a language other than English does not matter.
# Best effort, as in the agent: icacls ships with Windows, and the agent does it again at the first save.
try {
  & (Join-Path $env:SystemRoot 'System32\icacls.exe') $dataDir /setowner '*S-1-5-32-544' | Out-Null      # 8.0.2: the folder belongs to the Administrators group, whoever made it
  & (Join-Path $env:SystemRoot 'System32\icacls.exe') $dataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
} catch {
  Write-Warning "Could not restrict $dataDir to SYSTEM and Administrators: $($_.Exception.Message)"
}

# ── Self-signed CA trust (optional) ───────────────────────────────────────────
$caPath = Join-Path $dataDir 'ca.crt'
if ($CaFingerprint -or $Ca) {
  $tmpCa = Join-Path $env:TEMP ('rp-ca-' + [guid]::NewGuid().ToString('N') + '.crt')
  if (-not $Ca) { $Ca = "http://$(([uri]$Server).Host)/ca.crt" }
  Write-Host "Fetching CA from $Ca ..."
  if ($Ca -match '^https?://') { Invoke-WebRequest -Uri $Ca -OutFile $tmpCa -UseBasicParsing }
  else { Copy-Item $Ca $tmpCa -Force }
  $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $tmpCa
  if ($CaFingerprint) {
    $got  = $cert.GetCertHashString('SHA256').ToUpper()
    $want = ($CaFingerprint -replace '[^0-9A-Fa-f]', '').ToUpper()
    if ($got -ne $want) { throw "CA FINGERPRINT MISMATCH - refusing to trust (expected $want, got $got)" }
    Write-Host "CA fingerprint verified ($got)" -ForegroundColor Green
  } else {
    Write-Warning 'No -CaFingerprint - trusting fetched CA WITHOUT verification (TOFU).'
  }
  if ($CaFingerprint) {
    # Install exactly the certificate that was checked. X509Certificate2 reads the first certificate of a
    # file, so a file that began with the real CA and went on with another one passed the check above and was
    # then trusted whole. Write the checked certificate out on its own, as PEM.
    $b64 = [Convert]::ToBase64String($cert.RawData, [Base64FormattingOptions]::InsertLineBreaks)
    [IO.File]::WriteAllText($caPath, "-----BEGIN CERTIFICATE-----`n$b64`n-----END CERTIFICATE-----`n")
  } else {
    Copy-Item $tmpCa $caPath -Force
  }
  Remove-Item $tmpCa -Force -ErrorAction SilentlyContinue
  [Environment]::SetEnvironmentVariable('RP_CA_BUNDLE', $caPath, 'Machine')
  $env:RP_CA_BUNDLE = $caPath
  Write-Host "CA installed -> $caPath" -ForegroundColor Green
}

# ── Get the agent: from beside this script, else download from the server ─────
$src = Join-Path $PSScriptRoot 'remotepower-agent-win.py'
if (Test-Path $src) {
  Copy-Item $src $agent -Force
} else {
  Write-Host "Downloading the agent from $Server ..."
  $want = ''
  try { $want = (Invoke-RestMethod -Uri "$Server/api/agent/win/version" -UseBasicParsing).sha256 } catch {}
  # 7.4.9: no checksum to compare with is a stop, not a pass. This step used to be skipped without a word when the request failed,
  # so the one case where the agent could not be checked was the one that installed it unchecked.
  if (-not $want) { throw "Could not read the agent's checksum from $Server - refusing to install an agent that cannot be verified." }
  Invoke-WebRequest -Uri "$Server/api/agent/win/download" -OutFile $agent -UseBasicParsing
  $got = (Get-FileHash -Path $agent -Algorithm SHA256).Hash.ToLower()
  if ($got -ne $want.ToLower()) {
    Remove-Item $agent -Force -ErrorAction SilentlyContinue
    throw "Agent checksum mismatch - refusing to install (expected $want, got $got)."
  }
  Write-Host 'Agent checksum verified.' -ForegroundColor Green
}

# psutil (richer metrics) + pywin32 (real Windows service). Best-effort.
try { & python -m pip install --quiet --disable-pip-version-check psutil } catch {
  Write-Warning 'psutil install failed - the agent will report a reduced metric set.'
}
$havePywin32 = $false
try {
  & python -m pip install --quiet --disable-pip-version-check pywin32 | Out-Null
  & python -c "import win32serviceutil" 2>$null
  if ($LASTEXITCODE -eq 0) {
    $havePywin32 = $true
    $ppi = Join-Path (Split-Path (Get-Command python).Source) 'Scripts\pywin32_postinstall.py'
    if (Test-Path $ppi) { & python $ppi -install -quiet 2>$null | Out-Null }
  }
} catch {}

# ── Enroll ────────────────────────────────────────────────────────────────────
# The PIN and the token go in the environment, not on the command line, where any local account would read them in the process list.
$enrollArgs = @($agent, '--enroll', '--server', $Server, '--name', $Name)
try {
  if ($Pin)   { $env:REMOTEPOWER_ENROLL_PIN = $Pin }
  if ($Token) { $env:REMOTEPOWER_ENROLL_TOKEN = $Token }
  & python @enrollArgs
  $enrollExit = $LASTEXITCODE
} finally {
  Remove-Item Env:REMOTEPOWER_ENROLL_PIN -ErrorAction SilentlyContinue
  Remove-Item Env:REMOTEPOWER_ENROLL_TOKEN -ErrorAction SilentlyContinue
}
if ($enrollExit -ne 0) { throw 'Enrollment failed.' }

# ── Persistence: a real Windows service (preferred), else a SYSTEM task ────────
schtasks /delete /tn RemotePowerAgent /f 2>$null | Out-Null
sc.exe stop RemotePowerAgent 2>$null | Out-Null
sc.exe delete RemotePowerAgent 2>$null | Out-Null

$installedAs = ''
if ($havePywin32) {
  & python $agent --install-service
  Start-Sleep -Seconds 2
  if ((sc.exe query RemotePowerAgent 2>$null) -match 'RUNNING|START_PENDING|STOPPED') { $installedAs = 'service' }
}
if (-not $installedAs) {
  # Fallback scheduled task. Resolve a machine-wide interpreter SYSTEM can launch
  # (a per-user / Microsoft Store Python fails under SYSTEM with 0x80070780).
  $py = (Get-Command python).Source
  if ($py -match '\\WindowsApps\\' -or $py -match '(?i)\\Users\\') {
    $mp = Get-ChildItem "$env:ProgramFiles\Python3*\python.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
    if ($mp) { $py = $mp.FullName }
  }
  $pyw = Join-Path (Split-Path $py) 'pythonw.exe'
  if (-not (Test-Path $pyw)) { $pyw = $py }
  if ($pyw -match '\\WindowsApps\\' -or $pyw -match '(?i)\\Users\\') {
    throw "Only a per-user/Store Python was found ($pyw); the SYSTEM task can't launch it. Install a machine-wide Python (all users) and re-run."
  }
  $action  = New-ScheduledTaskAction -Execute $pyw -Argument "`"$agent`" --run"
  $trigger = New-ScheduledTaskTrigger -AtStartup
  $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  $settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
  Register-ScheduledTask -TaskName 'RemotePowerAgent' -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings -Force | Out-Null
  Start-ScheduledTask -TaskName 'RemotePowerAgent'
  $installedAs = 'scheduled task'
}
Write-Host "RemotePower Windows agent installed as a $installedAs, enrolled, and started. It will appear on the dashboard within a minute." -ForegroundColor Green
