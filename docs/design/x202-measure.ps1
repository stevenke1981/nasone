#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Batch1Nas,
    [Parameter(Mandatory)] [string] $Batch2Nas,
    [Parameter(Mandatory)] [string] $OutputDirectory,
    [ValidateRange(2, 1000)] [int] $WritePairs = 48,
    [ValidateRange(3, 100000)] [int] $AuditLines = 10000,
    [ValidateRange(2, 100)] [int] $AuditRuns = 24
)

$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'This measurement uses the Windows state lock.' }
$Batch1Nas = (Resolve-Path -LiteralPath $Batch1Nas).Path
$Batch2Nas = (Resolve-Path -LiteralPath $Batch2Nas).Path
$out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
if (Test-Path -LiteralPath $out) { throw "Output directory already exists: $out" }
$volume = Get-Volume -DriveLetter ([IO.Path]::GetPathRoot($out)[0])
if ($volume.FileSystem -ne 'NTFS') { throw 'Use a fresh output directory on NTFS.' }
New-Item -ItemType Directory -Path $out | Out-Null

if (-not ('NasoneX202' -as [type])) { Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class NasoneX202 {
    public sealed class Sample {
        public int ExitCode;
        public string Stdout;
        public string Stderr;
        public double WallMs;
        public int BusyWindows;
        public double MaxPollGapMs;
        public double? LockLowerMs;
        public double? LockUpperMs;
    }

    private static bool Busy(FileStream file) {
        try {
            file.Lock(0, 1);
        } catch (IOException error) when ((error.HResult & 0xffff) == 33) {
            return true;
        }
        file.Unlock(0, 1);
        return false;
    }

    private static FileStream OpenLock(string path) =>
        new FileStream(path, FileMode.Open, FileAccess.ReadWrite,
            FileShare.ReadWrite | FileShare.Delete);

    public static bool ProbeControl(string path) {
        using var holder = OpenLock(path);
        using var observer = OpenLock(path);
        if (Busy(observer)) return false;
        holder.Lock(0, 1);
        bool held = Busy(observer);
        holder.Unlock(0, 1);
        return held && !Busy(observer);
    }

    private const uint CreateWaitableTimerHighResolution = 2;
    private const uint SynchronizeAndModify = 0x00100002;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeWaitHandle CreateWaitableTimerExW(
        IntPtr attributes, string name, uint flags, uint access);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetWaitableTimer(
        SafeWaitHandle handle, ref long dueTime, int period, IntPtr routine, IntPtr argument, bool resume);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(SafeWaitHandle handle, uint milliseconds);

    private static void WaitBetweenProbes(SafeWaitHandle timer) {
        long delay = -5000; // 500 microseconds in relative 100 ns units.
        if (!SetWaitableTimer(timer, ref delay, 0, IntPtr.Zero, IntPtr.Zero, false)) {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "SetWaitableTimer");
        }
        if (WaitForSingleObject(timer, 1000) != 0) {
            throw new IOException("The lock probe timer did not signal within one second");
        }
    }

    private static void SampleLock(Process child, Stopwatch clock, FileStream observer, Sample sample) {
        using var timer = CreateWaitableTimerExW(
            IntPtr.Zero, null, CreateWaitableTimerHighResolution, SynchronizeAndModify);
        if (timer.IsInvalid) {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateWaitableTimerExW");
        }
        bool occupied = false;
        double lastProbe = 0, lastFree = 0, freeBefore = 0, firstBusy = 0, lastBusy = 0;
        do {
            double start = clock.Elapsed.TotalMilliseconds;
            bool busy = Busy(observer);
            double ms = clock.Elapsed.TotalMilliseconds;
            sample.MaxPollGapMs = Math.Max(sample.MaxPollGapMs, ms - lastProbe);
            lastProbe = ms;
            if (busy) {
                if (!occupied) {
                    sample.BusyWindows++;
                    freeBefore = lastFree;
                    firstBusy = ms;
                }
                lastBusy = start;
            } else {
                if (occupied) {
                    sample.LockLowerMs = Math.Max(0, lastBusy - firstBusy);
                    sample.LockUpperMs = ms - freeBefore;
                }
                lastFree = start;
            }
            occupied = busy;
            if (child.HasExited) break;
            WaitBetweenProbes(timer);
        } while (clock.ElapsedMilliseconds < 15000);
        if (sample.BusyWindows != 1 || occupied) {
            sample.LockLowerMs = null;
            sample.LockUpperMs = null;
        }
    }

    public static Sample Run(string exe, string[] arguments, string lockPath) {
        var start = new ProcessStartInfo(exe) {
            UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true,
            CreateNoWindow = true, StandardOutputEncoding = new System.Text.UTF8Encoding(false),
            StandardErrorEncoding = new System.Text.UTF8Encoding(false),
        };
        foreach (var arg in arguments) start.ArgumentList.Add(arg);
        start.Environment.Remove("NASONE_MOCK_FAULT");
        using var child = new Process { StartInfo = start };
        using var observer = lockPath == "" ? null : OpenLock(lockPath);
        if (observer != null && Busy(observer)) throw new IOException("Fixture lock is already held");
        var sample = new Sample();
        var clock = Stopwatch.StartNew();
        child.Start();
        var stdout = child.StandardOutput.ReadToEndAsync();
        var stderr = child.StandardError.ReadToEndAsync();
        try {
            if (observer != null) SampleLock(child, clock, observer, sample);
            if (!child.WaitForExit(Math.Max(1, 15000 - (int)clock.ElapsedMilliseconds))) {
                throw new TimeoutException("nas exceeded 15 seconds");
            }
            sample.WallMs = clock.Elapsed.TotalMilliseconds;
            sample.ExitCode = child.ExitCode;
            sample.Stdout = stdout.GetAwaiter().GetResult();
            sample.Stderr = stderr.GetAwaiter().GetResult();
            return sample;
        } finally {
            if (!child.HasExited) child.Kill(entireProcessTree: true);
        }
    }
}
'@ }

function Invoke-BenchNas([string] $Binary, [string] $State, [string[]] $Command, [string] $LockPath = '') {
    $argv = @('--state-dir', $State, '--profile', 'default', '--json') + $Command
    $sample = [NasoneX202]::Run($Binary, $argv, $LockPath)
    if ($sample.ExitCode -ne 0) {
        throw "nas $Command exited $($sample.ExitCode): $($sample.Stdout) $($sample.Stderr)"
    }
    $envelope = ConvertFrom-Json -InputObject $sample.Stdout -Depth 40
    if ($envelope.ok -ne $true) { throw "Unexpected response to nas $Command" }
    [pscustomobject]@{ Sample = $sample; Envelope = $envelope }
}

function ShareProjection($envelope) {
    ConvertTo-Json -InputObject @($envelope.data.shares | Sort-Object name |
        Select-Object name, volume, description) -Compress
}

$binaries = [ordered]@{ batch1 = $Batch1Nas; batch2 = $Batch2Nas }
$states = @{}
foreach ($label in $binaries.Keys) {
    $states[$label] = Join-Path $out $label
    $null = Invoke-BenchNas $binaries[$label] $states[$label] @('init', '--seed', 'home-4bay')
}
$initial1 = Invoke-BenchNas $Batch1Nas $states.batch1 @('share', 'list')
$initial2 = Invoke-BenchNas $Batch2Nas $states.batch2 @('share', 'list')
if ((ShareProjection $initial1.Envelope) -cne (ShareProjection $initial2.Envelope)) {
    throw 'The seed share lists differ.'
}

$warmups = 4
$writes = foreach ($i in 1..($WritePairs + $warmups)) {
    $order = if ($i % 2 -eq 1) { @('batch1', 'batch2') } else { @('batch2', 'batch1') }
    foreach ($label in $order) {
        $run = Invoke-BenchNas $binaries[$label] $states[$label] @(
            'share', 'create', ('x202-{0:d4}' -f $i), '--volume', 'volume1', '--description', 'x202'
        )
        if ($run.Envelope.meta.revision -ne $i) { throw "Unexpected committed revision in $label." }
        if ($i -gt $warmups) {
            [pscustomobject]@{
                pair = $i - $warmups
                batch = $label
                first = $order[0] -eq $label
                wall_ms = $run.Sample.WallMs
                invoke_ms = $run.Envelope.meta.duration_ms
            }
        }
    }
}
$final1 = Invoke-BenchNas $Batch1Nas $states.batch1 @('share', 'list')
$final2 = Invoke-BenchNas $Batch2Nas $states.batch2 @('share', 'list')
if ((ShareProjection $final1.Envelope) -cne (ShareProjection $final2.Envelope)) {
    throw 'The final share lists differ.'
}
$writes | Export-Csv -LiteralPath (Join-Path $out 'write-samples.csv')
Write-Host "Paired writes complete: $WritePairs per batch"

$audit = Join-Path $out 'audit'
$null = Invoke-BenchNas $Batch2Nas $audit @('init', '--seed', 'home-4bay')
$null = Invoke-BenchNas $Batch2Nas $audit @('share', 'create', 'x202-audit', '--volume', 'volume1')
for ($line = 3; $line -le $AuditLines; $line++) {
    $null = Invoke-BenchNas $Batch2Nas $audit @(
        'share', 'update', 'x202-audit', '--description', ('fixture-{0:d6}' -f $line)
    )
    if ($line % 500 -eq 0) { Write-Host "Audit fixture lines: $line / $AuditLines" }
}

$profile = Join-Path $audit 'profiles/default'
$lock = Join-Path $profile 'state.lock'
$hashPaths = @((Join-Path $profile 'state.json'), (Join-Path $profile 'audit.jsonl'))
$before = @(Get-FileHash -LiteralPath $hashPaths -Algorithm SHA256)
if (-not [NasoneX202]::ProbeControl($lock)) { throw 'The lock probe control failed.' }
$auditSamples = foreach ($i in 1..($AuditRuns + 3)) {
    foreach ($mode in @('plain', 'lock')) {
        $sampleLock = if ($mode -eq 'lock') { $lock } else { '' }
        $run = Invoke-BenchNas $Batch2Nas $audit @('audit', 'verify') $sampleLock
        $report = $run.Envelope.data
        if ($report.complete -ne $true -or $report.tail -ne 'valid' -or
            $report.physical_lines -ne $AuditLines -or $report.chained_lines -ne $AuditLines -or
            $report.anchor_seq -ne $AuditLines -or $report.state_revision -ne ($AuditLines - 1)) {
            throw "Audit fixture failed verification at sample $i ($mode)."
        }
        if ($i -gt 3) {
            [pscustomobject]@{
                run = $i - 3
                mode = $mode
                wall_ms = $run.Sample.WallMs
                invoke_ms = $run.Envelope.meta.duration_ms
                busy_windows = $run.Sample.BusyWindows
                lock_lower_ms = $run.Sample.LockLowerMs
                lock_upper_ms = $run.Sample.LockUpperMs
                max_poll_gap_ms = $run.Sample.MaxPollGapMs
            }
        }
    }
}
$after = @(Get-FileHash -LiteralPath $hashPaths -Algorithm SHA256)
if (Compare-Object $before $after -Property Path, Hash) { throw 'Verification changed fixture bytes.' }
$auditSamples | Export-Csv -LiteralPath (Join-Path $out 'audit-samples.csv')
[pscustomobject]@{
    write_pairs = $WritePairs
    write_warmups = $warmups
    audit_runs_per_mode = $AuditRuns
    audit_warmups_per_mode = 3
    audit_lines = $AuditLines
    audit_bytes = (Get-Item -LiteralPath $hashPaths[1]).Length
    audit_sha256 = $before[1].Hash
    batch1_nas_sha256 = (Get-FileHash -LiteralPath $Batch1Nas).Hash
    batch2_nas_sha256 = (Get-FileHash -LiteralPath $Batch2Nas).Hash
} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $out 'run.json') -Encoding utf8
Write-Host "Audit verification complete: $AuditRuns per mode, $AuditLines lines"
