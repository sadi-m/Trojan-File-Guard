#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Menu', 'Status', 'Watch', 'File', 'Quick', 'Full')]
    [string]$Mode = 'Menu',
    [string[]]$AdditionalFolders = @(),
    [switch]$WithoutDownloads,
    [switch]$IncludeExisting,
    [string]$Path
)

$ErrorActionPreference = 'Stop'

function Get-DefenderExecutable {
    $platform = Join-Path $env:ProgramData 'Microsoft\Windows Defender\Platform'
    if (Test-Path -LiteralPath $platform -PathType Container) {
        $versions = Get-ChildItem -LiteralPath $platform -Directory |
            Where-Object Name -Match '^\d+(\.\d+){3}(-\d+)?$' |
            Sort-Object @{ Expression = { [version]($_.Name -split '-')[0] }; Descending = $true },
                        @{ Expression = { [int]($_.Name -split '-')[1] }; Descending = $true }
        foreach ($version in $versions) {
            $candidate = Join-Path $version.FullName 'MpCmdRun.exe'
            if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
        }
    }
    $fallback = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
    if (Test-Path -LiteralPath $fallback -PathType Leaf) { return $fallback }
    throw 'MpCmdRun.exe was not found.'
}

function Invoke-DefenderScan {
    param([int]$ScanType, [string]$FilePath)

    $process = New-Object System.Diagnostics.Process
    try {
        $process.StartInfo.FileName = Get-DefenderExecutable
        $process.StartInfo.Arguments = "-Scan -ScanType $ScanType"
        $process.StartInfo.UseShellExecute = $false
        $process.StartInfo.CreateNoWindow = $true
        $process.StartInfo.RedirectStandardOutput = $true
        $process.StartInfo.RedirectStandardError = $true
        $process.StartInfo.StandardOutputEncoding = [Text.Encoding]::UTF8
        $process.StartInfo.StandardErrorEncoding = [Text.Encoding]::UTF8
        if ($ScanType -eq 3) {
            # A resolved Windows file path cannot contain a double quote or end in a backslash.
            $process.StartInfo.Arguments += ' -DisableRemediation -File "' + $FilePath + '"'
        }
        [void]$process.Start()
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        $timer = [Diagnostics.Stopwatch]::StartNew()
        while (!$process.WaitForExit(250)) {
            if ($ScanType -eq 3 -and $timer.Elapsed.TotalMinutes -ge 5) {
                $process.Kill()
                throw 'MpCmdRun.exe did not return within five minutes.'
            }
        }
        [pscustomobject]@{
            ExitCode = $process.ExitCode
            Output = $output.GetAwaiter().GetResult()
            Errors = $errors.GetAwaiter().GetResult()
        }
    } finally { $process.Dispose() }
}

function Get-FileVerdict {
    param($Scan, [string]$FilePath)

    $lines = @($Scan.Output -split '\r?\n' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($lines -match '^(?:-\s*)?Scan result:\s+[1-9]\d*\s+threats? found\.?$' -or
        ($lines -contains 'LIST OF DETECTED THREATS' -and $lines -match '^Threat\s*:\s*\S')) {
        return 'Threat'
    }
    # Accept only the complete observed response for this exact path. Unknown output stays unknown.
    if ($Scan.ExitCode -eq 0 -and [string]::IsNullOrWhiteSpace($Scan.Errors) -and
        $lines.Count -eq 3 -and $lines[0] -eq 'Scan starting...' -and
        $lines[1] -eq 'Scan finished.' -and $lines[2] -eq "Scanning $FilePath found no threats.") {
        return 'NoDetection'
    }
    return 'Unknown'
}

function Get-LocalItem {
    param([string]$LiteralPath, [switch]$Directory)

    $item = Get-Item -LiteralPath $LiteralPath -Force
    if ($item.PSProvider.Name -ne 'FileSystem' -or $item.FullName -notmatch '^[A-Za-z]:\\' -or
        $item.PSIsContainer -ne $Directory.IsPresent) {
        throw 'Select a regular path on a local drive.'
    }
    $drive = New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($item.FullName))
    if ($drive.DriveType -notin @('Fixed', 'Removable')) { throw 'The drive is not local.' }
    $ancestor = $item
    while ($null -ne $ancestor) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'The path contains a link, mount point or cloud placeholder.'
        }
        if ($ancestor.PSIsContainer) { $ancestor = $ancestor.Parent }
        else { $ancestor = $ancestor.Directory }
    }
    return $item
}

function Get-FileStamp($Item) {
    return "$($Item.Length):$($Item.LastWriteTimeUtc.Ticks):$($Item.CreationTimeUtc.Ticks)"
}

function Get-VersionKey([string]$FilePath, [string]$Stamp) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $digest = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("$FilePath`0$Stamp"))
        return [BitConverter]::ToString($digest).Replace('-', '').ToLowerInvariant()
    } finally { $sha.Dispose() }
}

function Read-WatchState([string]$File) {
    $state = @{}
    if (!$File) { return $state }
    try {
        $item = Get-Item -LiteralPath $File
        if ($item.Length -gt 1MB) { return $state }
        $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        foreach ($line in Get-Content -LiteralPath $File) {
            if ($line -match '^([a-f0-9]{64}) ([0-9]{1,12})$') {
                $time = [long]$Matches[2]
                if ($time -ge $now - 604800 -and $time -le $now) { $state[$Matches[1]] = $time }
            }
        }
    } catch { }
    return $state
}

function Write-WatchState([string]$File, $State) {
    $directory = [IO.Path]::GetDirectoryName($File)
    [void][IO.Directory]::CreateDirectory($directory)
    $temporary = [IO.Path]::Combine($directory, [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        $cutoff = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - 604800
        $entries = $State.GetEnumerator() | Where-Object Value -GE $cutoff |
            Sort-Object Value -Descending | Select-Object -First 8192
        [string[]]$lines = @($entries | ForEach-Object { "$($_.Key) $($_.Value)" })
        [IO.File]::WriteAllLines($temporary, $lines)
        if ([IO.File]::Exists($File)) { [IO.File]::Replace($temporary, $File, [NullString]::Value) }
        else { [IO.File]::Move($temporary, $File) }
    } finally {
        if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
    }
}

function Get-DefenderFailure($Scan) {
    $diagnostic = "$($Scan.Output)`n$($Scan.Errors)"
    if ($diagnostic -match '0x80070005|access is denied|access denied') {
        return 'Defender reported a permissions error.'
    }
    if ($diagnostic -match '0x800106ba|service.{0,30}(?:stopped|not running|disabled)') {
        return 'The Microsoft Defender service is unavailable. Check Defender status.'
    }
    if ($diagnostic -match 'cancel(?:led|ed)|timed out') {
        return 'Defender reported a cancelled or timed-out scan.'
    }
    if ($diagnostic -match '(?im)^(?:error: )?.*(?:skip(?:ped)?|encrypted|excluded|scan limit)') {
        return 'Defender reported skipped or restricted content.'
    }
    return "Defender did not confirm a complete scan for this file (exit code $($Scan.ExitCode))."
}

function Test-GuardFile {
    param([string]$FilePath, [string]$ExpectedStamp, [switch]$Announce)

    $stream = $null
    $started = $false
    try {
        $item = Get-LocalItem $FilePath
        $stream = [IO.File]::Open($item.FullName, 'Open', 'Read', 'Read')
        $item.Refresh()
        $version = Get-FileStamp $item
        if (!$item.Exists -or ($ExpectedStamp -and $version -ne $ExpectedStamp)) {
            return @{ Verdict = 'Retry'; Detail = 'The file changed before scanning.' }
        }
        if ($Announce) { Write-Host "Checking: $FilePath" }
        $started = $true
        $scan = Invoke-DefenderScan -ScanType 3 -FilePath $item.FullName
        $verdict = Get-FileVerdict $scan $item.FullName
        $detail = if ($verdict -eq 'Unknown') { Get-DefenderFailure $scan }
            elseif ($verdict -eq 'Threat') { 'Defender explicitly reported a detection.' }
            else { '' }
        return Confirm-GuardResult $item.FullName @{ Verdict = $verdict; Started = $started; Version = $version; Detail = $detail }
    } catch [System.Management.Automation.ItemNotFoundException] {
        return @{ Verdict = 'Retry'; Started = $started; Detail = 'The file disappeared before verification finished.' }
    } catch [UnauthorizedAccessException] {
        return @{ Verdict = 'Unknown'; Started = $started; Detail = 'The file or Defender could not be opened with your current permissions.' }
    } catch [IO.IOException] {
        return @{ Verdict = 'Retry'; Started = $started; Detail = 'The file is busy or Windows could not read it. Odyssey will retry in watch mode.' }
    } catch {
        return @{ Verdict = 'Unknown'; Started = $started; Detail = $_.Exception.Message }
    } finally {
        if ($stream) { $stream.Dispose() }
    }
}

function Confirm-GuardResult([string]$FilePath, $Result) {
    if ($Result.Verdict -in @('Threat', 'NoDetection')) {
        try { $current = Get-FileStamp (Get-LocalItem $FilePath) }
        catch { $current = $null }
        if ($current -ne $Result.Version) {
            return @{ Verdict = 'Retry'; Started = $Result.Started; Detail = 'The file changed or disappeared before its result could be reported.' }
        }
    }
    return $Result
}

function Show-FileResult($FilePath, $Result) {
    $now = Get-Date -Format 'HH:mm:ss'
    switch ($Result.Verdict) {
        'Threat' { Write-Host "[$now] Threat detected - $FilePath" -ForegroundColor Red }
        'NoDetection' { Write-Host "[$now] Scanned, no detections - $FilePath" -ForegroundColor Green }
        default { Write-Host "[$now] Could not verify - $FilePath" -ForegroundColor Yellow }
    }
    if ($Result.Verdict -eq 'NoDetection') {
        Write-Host 'Open only if you trust the source. A scan cannot guarantee safety.'
    } else {
        Write-Host 'Do not open this file until you know why it was flagged or could not be scanned.'
        Write-Host $Result.Detail
    }
}

function Get-DownloadsFolder {
    $shellFolders = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
    $redirected = $shellFolders.PSObject.Properties['{374DE290-123F-4565-9164-39C4925E467B}']
    if ($redirected -and $redirected.Value) { return [Environment]::ExpandEnvironmentVariables($redirected.Value) }
    return (Join-Path $env:USERPROFILE 'Downloads')
}

function Watch-Folders {
    $requested = @($AdditionalFolders)
    if (!$WithoutDownloads) { $requested += Get-DownloadsFolder }
    if (!$requested.Count) { throw 'Specify at least one folder with -AdditionalFolders.' }
    $roots = @($requested | ForEach-Object { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($_) } | Select-Object -Unique)
    Write-Host ('Watching: ' + ($roots -join ', '))
    Write-Host 'Press Ctrl+C to stop.'
    $known = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $folderErrors = @{}
    $cacheFile = if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'Odyssey Saadi\processed-v1.txt' }
    $processed = Read-WatchState $cacheFile
    $cacheWarned = $false
    $temporaryExtensions = @('.crdownload', '.part', '.partial', '.tmp', '.download', '.filepart')
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        $seen = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
        foreach ($root in $roots) {
            try {
                $folder = Get-LocalItem $root -Directory
                $files = Get-ChildItem -LiteralPath $folder.FullName -File -Force
                [void]$folderErrors.Remove($root)
            } catch {
                if (!$folderErrors.ContainsKey($root)) { Write-Warning "Folder unavailable: $root. $_" }
                $folderErrors[$root] = $true
                continue
            }
            $partialTargets = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($file in $files) {
                if ($file.Extension -in $temporaryExtensions) {
                    [void]$partialTargets.Add($file.FullName.Substring(0, $file.FullName.Length - $file.Extension.Length))
                }
            }
            foreach ($file in $files) {
                if ($file.Extension -in $temporaryExtensions -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
                $filePath = $file.FullName
                $seen[$filePath] = $true
                if ($partialTargets.Contains($filePath)) {
                    [void]$known.Remove($filePath)
                    continue
                }
                $stamp = Get-FileStamp $file
                $now = $clock.Elapsed.TotalSeconds
                $entry = $known[$filePath]
                if ($null -eq $entry -or $entry.Stamp -ne $stamp) {
                    $key = Get-VersionKey $filePath $stamp
                    $cutoff = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - 604800
                    $known[$filePath] = @{
                        Stamp = $stamp; Key = $key; Since = $now; Next = $now + 5
                        Done = !$IncludeExisting -and $processed[$key] -ge $cutoff
                        ReportedFailure = $false; Announced = $false
                    }
                    continue
                }
                if ($entry.Done -or $now -lt $entry.Next) { continue }
                $result = Test-GuardFile $filePath $stamp -Announce:(!$entry.Announced)
                $result = Confirm-GuardResult $filePath $result
                $entry.Announced = $entry.Announced -or $result.Started
                if ($result.Verdict -in @('Threat', 'NoDetection')) {
                    Show-FileResult $filePath $result
                    $entry.Done = $true
                    $processed[$entry.Key] = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
                    if ($processed.Count -gt 8192) {
                        $bounded = @{}
                        $processed.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 8192 |
                            ForEach-Object { $bounded[$_.Key] = $_.Value }
                        $processed = $bounded
                    }
                    try {
                        if (!$cacheFile) { throw 'Local application data folder is unavailable.' }
                        Write-WatchState $cacheFile $processed
                    } catch {
                        if (!$cacheWarned) { Write-Warning "Local scan state is unavailable. Files may be checked again after restarting. $($_.Exception.Message)" }
                        $cacheWarned = $true
                    }
                } elseif ($result.Verdict -eq 'Retry' -and ($now - $entry.Since) -lt 30) {
                    $entry.Next = $now + 2
                } else {
                    if (!$entry.ReportedFailure) { Show-FileResult $filePath $result }
                    $entry.ReportedFailure = $true
                    $entry.Next = $clock.Elapsed.TotalSeconds + 60
                }
            }
        }
        foreach ($filePath in @($known.Keys)) {
            if (!$seen.ContainsKey($filePath)) {
                $entry = $known[$filePath]
                if (!$entry.Done -and !$entry.ReportedFailure -and
                    !$folderErrors.ContainsKey([IO.Path]::GetDirectoryName($filePath))) {
                    Show-FileResult $filePath @{ Verdict = 'Unknown'; Detail = 'The file disappeared before it could be scanned.' }
                }
                if (!$folderErrors.ContainsKey([IO.Path]::GetDirectoryName($filePath))) {
                    [void]$known.Remove($filePath)
                }
            }
        }
        Start-Sleep -Seconds 2
    }
}

function Format-Flag($Value) {
    if ($null -eq $Value) { return 'unknown' }
    if ($Value) { return 'yes' }
    return 'no'
}

function Show-DefenderStatus {
    $status = Get-MpComputerStatus
    if (!$status) { throw 'Microsoft Defender did not report its status.' }
    [void](Get-DefenderExecutable)
    Write-Host "Microsoft Defender mode: $($status.AMRunningMode)"
    Write-Host "Service running: $(Format-Flag $status.AMServiceEnabled)"
    Write-Host "Antivirus enabled: $(Format-Flag $status.AntivirusEnabled)"
    Write-Host "Real-time protection: $(Format-Flag $status.RealTimeProtectionEnabled)"
    Write-Host "Signatures out of date (Defender status): $(Format-Flag $status.DefenderSignaturesOutOfDate)"
    Write-Host "Signatures $($status.AntivirusSignatureVersion), last updated: $($status.AntivirusSignatureLastUpdated)"
}

function Start-SystemScan([int]$ScanType) {
    Write-Host 'Microsoft Defender is scanning. Wait for the result.'
    $scan = Invoke-DefenderScan $ScanType
    if ($scan.ExitCode -eq 0 -and $scan.Output -match '(?m)^Scan finished\.\s*$' -and
        [string]::IsNullOrWhiteSpace($scan.Errors)) {
        Write-Host 'Scan completed. Defender either found no threats or successfully remediated its detections.'
    } else {
        Write-Warning "Scan outcome unconfirmed (Defender exit code $($scan.ExitCode)). A detection or scan error may require attention."
    }
    if ($scan.Output) { Write-Host $scan.Output.Trim() }
    if ($scan.Errors) { Write-Host $scan.Errors.Trim() }
    Write-Host 'Details: Windows Security > Virus & threat protection > Protection history.'
}

function Invoke-Guard([string]$Action) {
    switch ($Action) {
        'Status' { Show-DefenderStatus }
        'Watch' {
            try { Watch-Folders }
            finally { [Console]::WriteLine('Stopped') }
        }
        'File' {
            if (!$Path) { throw 'Specify a file with -Path.' }
            Write-Host "Checking: $Path"
            Show-FileResult $Path (Confirm-GuardResult $Path (Test-GuardFile $Path))
        }
        'Quick' { Start-SystemScan 1 }
        'Full' { Start-SystemScan 2 }
    }
}

# Dot-sourcing loads the functions for tests without starting a scan or watcher.
if ($MyInvocation.InvocationName -eq '.') { return }
if ($Mode -eq 'Menu') {
    if (![Console]::IsOutputRedirected) {
        if ($Host.UI.RawUI.WindowSize.Width -ge 50) {
            Get-Content -LiteralPath (Join-Path $PSScriptRoot 'assets\terminal-banner.txt') | Write-Host
        } else { Write-Host 'ODYSSEY' }
        Write-Host 'Odyssey Saadi - Computer protection against trojans'
        Write-Host 'GitHub: sadi-m'
    }
    while ($true) {
        Write-Host "`n1. Watch incoming files   2. Defender status"
        Write-Host '3. Quick scan   4. Full scan   0. Exit'
        $choice = Read-Host 'Choose a mode (Enter to watch)'
        if ($null -eq $choice -or $choice -eq '0') { break }
        if ([string]::IsNullOrWhiteSpace($choice)) { $choice = '1' }
        $actions = @{ '1' = 'Watch'; '2' = 'Status'; '3' = 'Quick'; '4' = 'Full' }
        if (!$actions.ContainsKey($choice)) { continue }
        try {
            if ($choice -eq '1' -and !$AdditionalFolders.Count -and !$WithoutDownloads) {
                $folders = @(while ($true) {
                    $folder = Read-Host 'Additional folder path (Enter to start watching Downloads and any extras)'
                    if ([string]::IsNullOrWhiteSpace($folder)) { break }
                    $folder.Trim().Trim('"')
                })
                & {
                    $AdditionalFolders = $folders
                    Invoke-Guard 'Watch'
                }
            } else { Invoke-Guard $actions[$choice] }
        }
        catch { Write-Warning "Operation failed. $_" }
    }
} else {
    try { Invoke-Guard $Mode }
    catch {
        Write-Warning "Operation failed. $_"
        exit 1
    }
}
