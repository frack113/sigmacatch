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

# dg_windows_registry_value_set, dg_windows_registry_key_created (a key and
# a value under HKCU), dg_windows_registry_key_renamed (driver only) and
# dg_windows_registry_key_deleted
New-Item -Path 'HKCU:\sigmacatch-probe' -Force | Out-Null
Set-ItemProperty -Path 'HKCU:\sigmacatch-probe' -Name 'sigmacatch-diag' -Value 'diag'
# Rename-Item recreates the key under its new name; the driver reports a rename
# only for NtRenameKey.
try {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace Diag {
    public static class Registry {
        [StructLayout(LayoutKind.Sequential)]
        public struct UNICODE_STRING { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
        [DllImport("advapi32.dll")]
        public static extern int RegOpenKeyEx(UIntPtr hKey, string lpSubKey, uint ulOptions, int samDesired, out IntPtr phkResult);
        [DllImport("advapi32.dll")]
        public static extern int RegCloseKey(IntPtr hKey);
        [DllImport("ntdll.dll")]
        public static extern int NtRenameKey(IntPtr hKey, ref UNICODE_STRING NewName);
    }
}
'@
    $newName = 'sigmacatch-probe-renamed'
    $key = [IntPtr]::Zero
    $status = [Diag.Registry]::RegOpenKeyEx([UIntPtr]::new([uint64]2147483649), 'sigmacatch-probe', 0, 0xF003F, [ref]$key)
    if ($status -eq 0) {
        $name = [Diag.Registry+UNICODE_STRING]::new()
        $name.Buffer = [Runtime.InteropServices.Marshal]::StringToHGlobalUni($newName)
        $name.Length = [uint16]($newName.Length * 2)
        $name.MaximumLength = [uint16]($name.Length + 2)
        [void][Diag.Registry]::NtRenameKey($key, [ref]$name)
        [Runtime.InteropServices.Marshal]::FreeHGlobal($name.Buffer)
        [void][Diag.Registry]::RegCloseKey($key)
    }
    else {
        Write-Warning "registry rename step failed: RegOpenKeyEx returned $status"
    }
}
catch {
    Write-Warning "registry rename step failed: $($_.Exception.Message)"
}
if (-not (Test-Path 'HKCU:\sigmacatch-probe-renamed')) { Rename-Item -Path 'HKCU:\sigmacatch-probe' -NewName 'sigmacatch-probe-renamed' -ErrorAction SilentlyContinue }
Remove-Item -Path 'HKCU:\sigmacatch-probe-renamed' -Recurse -Force -ErrorAction SilentlyContinue

# dg_windows_file_deleted
Set-Content -LiteralPath (Join-Path $work 'payload.deleted') -Value 'delete'
Remove-Item -LiteralPath (Join-Path $work 'payload.deleted') -Force

# dg_windows_stream_created (an alternate data stream on a file)
Set-Content -LiteralPath (Join-Path $work 'payload.stream') -Value 'base'
Set-Content -LiteralPath (Join-Path $work 'payload.stream:diag') -Value 'diag'

# dg_windows_file_creation_time_changed (driver only)
(Get-Item -LiteralPath (Join-Path $work 'payload.created')).CreationTime = (Get-Date).AddDays(-1)

# dg_windows_file_executable_detected (a file that starts with MZ)
[System.IO.File]::WriteAllBytes((Join-Path $work 'payload.exe.mz'), [byte[]](0x4D, 0x5A, 0, 0, 0, 0, 0, 0))

# dg_windows_process_terminated (driver only): a short-lived system tool
& (Join-Path $env:SystemRoot 'System32\hostname.exe') | Out-Null

# dg_windows_pipe_created (driver only). The server must be opened in
# asynchronous mode for BeginWaitForConnection.
$pipe = New-Object System.IO.Pipes.NamedPipeServerStream('sigmacatch-diag-pipe', [System.IO.Pipes.PipeDirection]::InOut, 1, [System.IO.Pipes.PipeTransmissionMode]::Byte, [System.IO.Pipes.PipeOptions]::Asynchronous)
$pipeClient = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'sigmacatch-diag-pipe', [System.IO.Pipes.PipeDirection]::InOut)
try {
    $pending = $pipe.BeginWaitForConnection($null, $null)
    $pipeClient.Connect(5000)
    $pipe.EndWaitForConnection($pending)
}
catch {
    Write-Warning "pipe step failed: $($_.Exception.Message)"
}
finally {
    $pipeClient.Close()
    $pipe.Dispose()
}

# The steps below read the Win32 API. They need the elevation sigmacatch
# already needs for its ETW session. A failing step warns and lets the next
# ones run.
try {
Add-Type -Namespace Diag -Name Native -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern IntPtr LoadLibrary(string lpLibFileName);
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
public static extern IntPtr GetProcAddress(IntPtr hModule, string lpProcName);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern IntPtr CreateRemoteThread(IntPtr hProcess, IntPtr lpThreadAttributes, uint dwStackSize, IntPtr lpStartAddress, IntPtr lpParameter, uint dwCreationFlags, out uint lpThreadId);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool CloseHandle(IntPtr hObject);
'@
}
catch {
    Write-Warning "Add-Type failed: $($_.Exception.Message)"
}

# dg_windows_image_loaded (driver only): a DLL PowerShell does not load by itself
try {
    [Diag.Native]::LoadLibrary((Join-Path $env:SystemRoot 'System32\msi.dll')) | Out-Null
}
catch {
    Write-Warning "LoadLibrary msi.dll failed: $($_.Exception.Message)"
}

# dg_windows_process_accessed and dg_windows_remote_thread (driver only): a
# target that must be more than two seconds old when the thread is created
$target = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\timeout.exe') -ArgumentList '/t', '30' -WindowStyle Hidden -PassThru
Start-Sleep -Seconds 4
try {
$kernel32 = [Diag.Native]::LoadLibrary((Join-Path $env:SystemRoot 'System32\kernel32.dll'))
$sleepAddress = [Diag.Native]::GetProcAddress($kernel32, 'Sleep')
$threadId = [uint32]0
foreach ($access in @([uint32]0x10, [uint32]0x1F0FFF)) {
    $handle = [Diag.Native]::OpenProcess($access, $false, [uint32]$target.Id)
    if ($access -eq 0x1F0FFF -and $handle -ne [IntPtr]::Zero) {
        [void][Diag.Native]::CreateRemoteThread($handle, [IntPtr]::Zero, 0, $sleepAddress, [IntPtr]1000, 0, [ref]$threadId)
    }
    if ($handle -ne [IntPtr]::Zero) { [void][Diag.Native]::CloseHandle($handle) }
}
}
catch {
    Write-Warning "process access / remote thread step failed: $($_.Exception.Message)"
}
Stop-Process -Id $target.Id -Force -ErrorAction SilentlyContinue

# dg_windows_raw_device_read (driver only): the first 512 bytes of disk 0
try {
    $disk = New-Object System.IO.FileStream('\\.\PhysicalDrive0', [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $sector = New-Object byte[] 512
        [void]$disk.Read($sector, 0, 512)
    }
    finally {
        $disk.Close()
    }
}
catch {
    Write-Warning "raw read of \\.\PhysicalDrive0 failed: $($_.Exception.Message)"
}

# dg_windows_powershell_start reads the marker in the command line of this
# PowerShell session; write it out so the run log shows it was given.
Write-Output "marker: $Marker"

Write-Output "Windows payload done; sleeping $sleepSeconds s before the stop file"
Start-Sleep -Seconds $sleepSeconds

# Stop sigmacatch (graceful shutdown: drain, then flush).
Set-Content -LiteralPath $stopFile -Value 'stop'
