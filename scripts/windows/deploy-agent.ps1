# Install (or update) the host agent on an Ubuntu VM from this PC, in one command.
#
#   powershell -ExecutionPolicy Bypass -File scripts\windows\deploy-agent.ps1 -Server 192.168.15.129 -User ahmed -RealMode
#
# Copies the project (never .env, console\ or data\: they are git-ignored), authorizes the
# SSH key, runs scripts/ubuntu/setup-ubuntu.sh with sudo and, with -RealMode, turns dry-run off.
# ssh and sudo ask for the password in this window; nothing is stored.
param(
    [Parameter(Mandatory)][string]$Server,
    [string]$User = "ahmed",
    [string]$AnalystIP,                                    # default: this PC's address on the route to the VM
    [string]$Key = "$env:USERPROFILE\Downloads\key",
    [switch]$RealMode
)
$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
if (-not $AnalystIP) { $AnalystIP = (Find-NetRoute -RemoteIPAddress $Server | Select-Object -First 1).IPAddress }
foreach ($v in $Server, $AnalystIP) { if ($v -notmatch '^\d+(\.\d+){3}$') { throw "not an IPv4 address: $v" } }
if (-not (Test-Path "$Key.pub")) { throw "missing $Key.pub" }
$real = if ($RealMode) { 1 } else { 0 }

$tmp = Join-Path $env:TEMP "threatintel-deploy"
New-Item -ItemType Directory -Force $tmp | Out-Null
$utf8 = New-Object System.Text.UTF8Encoding($false)

Push-Location $root
try {
    # The working tree as it is now (uncommitted changes included), without the recordings.
    $files = git -c core.quotepath=off ls-files -co --exclude-standard |
        Where-Object { $_ -notlike "docs/demo-recording/*" -and (Test-Path -LiteralPath $_) }
    [IO.File]::WriteAllText("$tmp\files.txt", ($files -join "`n") + "`n", $utf8)
    tar.exe -czf "$tmp\project.tgz" -T "$tmp\files.txt"
    if ($LASTEXITCODE) { throw "tar failed" }
} finally { Pop-Location }
Copy-Item "$Key.pub" "$tmp\analyst.pub" -Force

$remote = @'
#!/usr/bin/env bash
# usage: install.sh <analyst ip> <1 = real mode>
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
install -d -m 0700 ~/.ssh
touch ~/.ssh/authorized_keys; chmod 0600 ~/.ssh/authorized_keys
key="$(tr -d '\r' < "$here/analyst.pub")"
grep -qxF "$key" ~/.ssh/authorized_keys || printf '\n%s\n' "$key" >> ~/.ssh/authorized_keys
mkdir -p ~/mcp-threatintel
tar -xzf "$here/project.tgz" -C ~/mcp-threatintel
cd ~/mcp-threatintel
echo "==> sudo: enter the VM password if asked"
sudo ANALYST_IP="$1" bash scripts/ubuntu/setup-ubuntu.sh
if [[ "$2" == 1 ]]; then
  echo "==> real mode (actions are applied)"
  sudo sed -i 's/^RESPONDER_DRY_RUN=.*/RESPONDER_DRY_RUN=false/' /etc/threatintel/responder.env
  sudo systemctl restart threatintel-responder
  sleep 4
fi
echo "==> checks"
systemctl is-active threatintel-responder
sudo grep -E '^(RESPONDER_DRY_RUN|RULES_EXECUTE|ALLOWED_CLIENTS|PROTECTED_USERS)=' /etc/threatintel/responder.env
sudo ss -ltnp | grep -E ':(3712|3713) '
sudo nft list chain inet threatintel input
sudo journalctl -u threatintel-responder -n 25 --no-pager -o cat
echo "DEPLOY_OK"
'@
[IO.File]::WriteAllText("$tmp\install.sh", $remote.Replace("`r`n", "`n"), $utf8)

$ssh = @("-o", "StrictHostKeyChecking=accept-new", "-i", $Key)
Write-Host "==> copying the project to $User@$Server (analyst PC: $AnalystIP)"
scp.exe @ssh -r $tmp "${User}@${Server}:"
if ($LASTEXITCODE) { throw "copy failed (wrong user or password?)" }
ssh.exe @ssh -t "$User@$Server" "bash threatintel-deploy/install.sh $AnalystIP $real; rc=`$?; rm -rf threatintel-deploy; exit `$rc"
if ($LASTEXITCODE) { throw "install failed" }
Remove-Item -Recurse -Force $tmp
Write-Host "Agent installed. Next: copy the console bundle (docs\RUN-SPLIT.md, step 2)."
