# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 sigmacatch contributors
# Diagnostics measurement round: the Windows payload (Event Log channels, Sysmon schema).
#
# Fires the rules under diags\rules\windows, then stops sigmacatch. The rules of the
# Sysmon schema read the events of the kernel driver and of the native ETW
# sessions alike; dg_windows_file_created needs the driver.
# Run it on the Windows VM, while sigmacatch captures with --diagnostics from the
# directory that holds this payload's parent directory. Give that directory as the
# first argument so the stop file lands where sigmacatch looks for it, and give the
# marker so the PowerShell start event carries it:
#   powershell.exe -ExecutionPolicy Bypass -File payload\windows.ps1 -SigmacatchCwd . -Marker sigmacatch-diag-ps
#
# The payload is frozen: it changes only together with the rule set.
param(
    [string]$SigmacatchCwd = '.',
    [string]$Marker = 'sigmacatch-diag-ps'
)

$ErrorActionPreference = 'Stop'

$stopFile = Join-Path $SigmacatchCwd '.sigmacatch.stop'
$work = Join-Path $env:TEMP 'sigmacatch-diag'
$port = 59999
$sleepSeconds = 30
if ($env:SLEEP_SECONDS) { $sleepSeconds = [int]$env:SLEEP_SECONDS }
$cmd = Join-Path $env:SystemRoot 'System32\cmd.exe'

# A stop file left by an earlier run would stop sigmacatch at once.
Remove-Item -LiteralPath $stopFile -Force -ErrorAction SilentlyContinue
if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
New-Item -ItemType Directory -Path $work | Out-Null

# dg_windows_file_created (file create, by PowerShell itself)
Set-Content -LiteralPath (Join-Path $work 'payload.created') -Value 'diagnostics measurement round'

# dg_windows_marker_command
& $cmd /c echo sigmacatch-diag-echo

# dg_windows_burst_event_count (three runs of one command)
& $cmd /c echo sigmacatch-diag-burst
& $cmd /c echo sigmacatch-diag-burst
& $cmd /c echo sigmacatch-diag-burst

# dg_windows_loopback_connection (a TCP connection opened by PowerShell)
$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $port)
$listener.Start()
try {
    $client = [System.Net.Sockets.TcpClient]::new()
    $client.Connect('127.0.0.1', $port)
    $client.Close()
}
finally {
    $listener.Stop()
}

# dg_windows_dns_query (a query for a name that does not resolve)
Resolve-DnsName -Name 'sigmacatch-diag.invalid' -DnsOnly -ErrorAction SilentlyContinue | Out-Null

# dg_windows_registry_value_set (a value written under HKCU)
New-Item -Path 'HKCU:\sigmacatch-probe' -Force | Out-Null
Set-ItemProperty -Path 'HKCU:\sigmacatch-probe' -Name 'sigmacatch-diag' -Value 'diag'
Remove-Item -Path 'HKCU:\sigmacatch-probe' -Recurse -Force

# dg_windows_powershell_start reads the marker in the command line of this
# PowerShell session; write it out so the run log shows it was given.
Write-Output "marker: $Marker"

Write-Output "Windows payload done; sleeping $sleepSeconds s before the stop file"
Start-Sleep -Seconds $sleepSeconds

# Stop sigmacatch (graceful shutdown: drain, then flush).
Set-Content -LiteralPath $stopFile -Value 'stop'
