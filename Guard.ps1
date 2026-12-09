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
    throw [IO.FileNotFoundException]::new('Не найден MpCmdRun.exe. Проверьте, установлен ли Microsoft Defender.')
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
                throw [TimeoutException]::new('Microsoft Defender не завершил проверку за пять минут.')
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
    $scopedDetection = '^Scanning ' + [regex]::Escape($FilePath) + ' found [1-9]\d* threats?\.$'
    if ($Scan.ExitCode -in @(0, 2) -and [string]::IsNullOrWhiteSpace($Scan.Errors) -and
        ($lines -match '^(?:-\s*)?Scan result:\s+[1-9]\d*\s+threats? found\.?$' -or
         $lines -match $scopedDetection -or
         ($lines -contains 'LIST OF DETECTED THREATS' -and $lines -match '^Threat\s*:\s*\S') -or
         @(Get-DefenderThreatNames $Scan.Output $FilePath).Count -gt 0)) {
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

function Get-DefenderThreatNames([string]$Output, [string]$FilePath) {
    $name = $null
    $listed = $false
    $inBlock = $false
    $resources = $false
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($line in ($Output -split '\r?\n')) {
        if ($line -match '^\s*=*\s*LIST OF DETECTED THREATS\s*=*\s*$') {
            $listed = $true
            $name = $null
            $inBlock = $false
            $resources = $false
        } elseif ($line -match '^\s*=+\s*$') {
            $listed = $false
            $name = $null
        } elseif ($listed -and $line -match '^\s*-+\s*Threat information\s*-+\s*$') {
            $inBlock = $true
            $name = $null
            $resources = $false
        } elseif ($listed -and $line -match '^\s*Threat\s*:\s*(.*?)\s*$') {
            $candidate = $Matches[1]
            $name = if ($inBlock -and $candidate -cmatch '^[A-Za-z][A-Za-z0-9_.-]{0,39}:[A-Za-z0-9_.-]{1,32}/[A-Za-z0-9_.!@+-]{1,100}$') { $candidate }
            $resources = $false
        } elseif ($name -and $line -match '^\s*Resources\s*:\s*[1-9]\d*\s+total\s*$') {
            $resources = $true
        } elseif ($resources -and $name -and $line -match '^\s*file\s*:\s*(.*?)\s*$' -and
            [string]::Equals($Matches[1], $FilePath, [StringComparison]::Ordinal) -and $names.Add($name)) {
            $name
            if ($names.Count -ge 3) { return }
        }
    }
}

function Get-LocalItem {
    param([string]$LiteralPath, [switch]$Directory)

    $item = Get-Item -LiteralPath $LiteralPath -Force
    if ($item.PSProvider.Name -ne 'FileSystem' -or $item.FullName -notmatch '^[A-Za-z]:\\' -or
        $item.PSIsContainer -ne $Directory.IsPresent) {
        throw 'Укажите обычный файл или папку на локальном диске.'
    }
    $drive = New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($item.FullName))
    if ($drive.DriveType -notin @('Fixed', 'Removable')) { throw 'Указанный диск не является локальным.' }
    $ancestor = $item
    while ($null -ne $ancestor) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'В пути есть ссылка, точка подключения или облачный заполнитель.'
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
    if ($diagnostic -match '(?im)\b(?:hr\s*=|error code\s*[:=])\s*0x80070005\b|^\s*(?:error:\s*)?access (?:is )?denied(?:[.:]|\s*$)') {
        return 'Defender сообщил об ошибке доступа. Проверьте права на чтение файла и повторите проверку.'
    }
    if ($diagnostic -match '(?im)\b(?:hr\s*=|error code\s*[:=])\s*0x800106ba\b|^\s*(?:error:\s*)?(?:Microsoft Defender(?: Antivirus)? )?service.{0,30}(?:stopped|not running|disabled)') {
        return 'Служба Microsoft Defender недоступна. Проверьте её состояние в «Безопасности Windows» перед повторной проверкой.'
    }
    if ($diagnostic -match '(?im)^\s*(?:error:\s*)?scan(?:ning)?\s+(?:was\s+)?(?:cancel(?:led|ed)|timed out)\b') {
        return 'Проверка отменена или истекло время ожидания. Дождитесь окончания других проверок Defender и повторите попытку.'
    }
    if ($diagnostic -match '(?im)^\s*(?:error:\s*)?(?:file (?:was )?skipped|skipping file|encrypted content|scan limit reached|file excluded)\b') {
        return 'Defender сообщил, что часть содержимого пропущена или недоступна. Оставьте файл закрытым и запросите у источника доступную для проверки копию.'
    }
    return "Defender не подтвердил полную проверку (код $($Scan.ExitCode)). Причина не установлена. Проверьте состояние Defender и повторите проверку."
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
            return @{ Verdict = 'Retry'; Detail = 'Файл изменился перед проверкой. Дождитесь завершения записи и проверьте новую версию.' }
        }
        if ($Announce) { Write-Host "Проверяем: $(Format-GuardPath $FilePath)" }
        $started = $true
        $scan = Invoke-DefenderScan -ScanType 3 -FilePath $item.FullName
        $verdict = Get-FileVerdict $scan $item.FullName
        $detail = if ($verdict -eq 'Unknown') { Get-DefenderFailure $scan }
        $names = if ($verdict -eq 'Threat') { Get-DefenderThreatNames $scan.Output $item.FullName }
        return Confirm-GuardResult $item.FullName @{ Verdict = $verdict; Started = $started; Version = $version; Detail = $detail; Names = $names }
    } catch [TimeoutException] {
        return @{ Verdict = 'Unknown'; Started = $started; Detail = 'Defender не завершил проверку за пять минут. Дождитесь окончания других проверок и повторите попытку.' }
    } catch [System.Management.Automation.ItemNotFoundException] {
        return @{ Verdict = 'Retry'; Started = $started; Detail = 'Файл исчез до завершения проверки. Если он появится снова, проверьте его заново.' }
    } catch [IO.FileNotFoundException] {
        $detail = if ($started) { 'Не удалось запустить Defender. Проверьте его наличие и состояние в «Безопасности Windows».' }
            else { 'Файл недоступен. Проверьте, что он существует, и повторите попытку.' }
        return @{ Verdict = 'Retry'; Started = $started; Detail = $detail }
    } catch [UnauthorizedAccessException] {
        return @{ Verdict = 'Unknown'; Started = $started; Detail = 'Не удалось получить доступ к файлу или Defender. Проверьте права на чтение файла и состояние Defender.' }
    } catch [IO.IOException] {
        return @{ Verdict = 'Retry'; Started = $started; Detail = 'Файл занят или Windows не смогла его прочитать. Дождитесь окончания записи и повторите проверку.' }
    } catch {
        return @{ Verdict = 'Unknown'; Started = $started; Detail = 'Проверку завершить не удалось. Причина не установлена. Проверьте, что файл доступен, и повторите попытку.' }
    } finally {
        if ($stream) { $stream.Dispose() }
    }
}

function Confirm-GuardResult([string]$FilePath, $Result) {
    if ($Result.Verdict -in @('Threat', 'NoDetection')) {
        try { $current = Get-FileStamp (Get-LocalItem $FilePath) }
        catch { $current = $null }
        if ($current -ne $Result.Version) {
            return @{ Verdict = 'Retry'; Started = $Result.Started; Detail = 'Файл изменился или исчез до вывода результата. Дождитесь завершения записи и проверьте актуальную версию.' }
        }
    }
    return $Result
}

function Invoke-ThreatSound {
    param(
        [scriptblock]$PlayTone = { [Console]::Beep(880, 120) },
        [scriptblock]$Pause = { Start-Sleep -Milliseconds 100 }
    )
    if ($env:ODYSSEY_NO_SOUND -eq '1') { return }
    try {
        for ($tone = 0; $tone -lt 3; $tone++) {
            if ($tone -gt 0) { [void](& $Pause) }
            [void](& $PlayTone)
        }
    } catch {
        # Audio availability does not affect the scan result.
    }
}

function Format-GuardPath([string]$FilePath) {
    return ($FilePath -replace '[\p{C}\p{Zl}\p{Zp}]', '?')
}

function Show-FileResult($FilePath, $Result) {
    $now = Get-Date -Format 'HH:mm:ss'
    $FilePath = Format-GuardPath $FilePath
    switch ($Result.Verdict) {
        'Threat' { Write-Host "[$now] Обнаружена угроза — $FilePath" -ForegroundColor Red }
        'NoDetection' { Write-Host "[$now] Проверено без обнаружений — $FilePath" -ForegroundColor Green }
        default { Write-Host "[$now] Не удалось проверить — $FilePath" -ForegroundColor Yellow }
    }
    if ($Result.Verdict -eq 'Threat') {
        if ($Result.Names) { Write-Host ('Имя угрозы: ' + ($Result.Names -join ', ')) }
        else { Write-Host 'Имя угрозы недоступно для этого файла.' }
        Write-Host 'Не открывайте файл. Проверьте уведомления и состояние защиты в «Безопасности Windows».'
    } elseif ($Result.Verdict -eq 'NoDetection') {
        Write-Host 'Открывайте файл, только если доверяете источнику. Проверка не гарантирует безопасность.'
    } else {
        Write-Host 'Оставьте файл закрытым до повторной проверки.'
        Write-Host $Result.Detail
    }
    if ($Result.Verdict -eq 'Threat') { Invoke-ThreatSound }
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
    if (!$requested.Count) { throw 'Укажите хотя бы одну папку с параметром -AdditionalFolders.' }
    $roots = @($requested | ForEach-Object { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($_) } | Select-Object -Unique)
    Write-Host ('Наблюдаем за папками: ' + ($roots -join ', '))
    Write-Host 'Чтобы остановить наблюдение, нажмите Ctrl+C.'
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
                if (!$folderErrors.ContainsKey($root)) { Write-Warning "Папка недоступна: $root. Проверьте путь и права на чтение." }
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
                        if (!$cacheFile) { throw 'Папка локальных данных недоступна.' }
                        Write-WatchState $cacheFile $processed
                    } catch {
                        if (!$cacheWarned) { Write-Warning 'Не удалось сохранить состояние наблюдения. После перезапуска Odyssey может проверить файлы повторно.' }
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
                    Show-FileResult $filePath @{ Verdict = 'Unknown'; Detail = 'Файл исчез до начала проверки. Если он появится снова, проверьте его заново.' }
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
    if ($null -eq $Value) { return 'неизвестно' }
    if ($Value) { return 'да' }
    return 'нет'
}

function Show-DefenderStatus {
    $status = Get-MpComputerStatus
    if (!$status) { throw 'Microsoft Defender не сообщил о своём состоянии.' }
    [void](Get-DefenderExecutable)
    Write-Host "Режим Microsoft Defender: $($status.AMRunningMode)"
    Write-Host "Служба запущена: $(Format-Flag $status.AMServiceEnabled)"
    Write-Host "Антивирус включён: $(Format-Flag $status.AntivirusEnabled)"
    Write-Host "Защита в реальном времени: $(Format-Flag $status.RealTimeProtectionEnabled)"
    Write-Host "Сигнатуры устарели (по данным Defender): $(Format-Flag $status.DefenderSignaturesOutOfDate)"
    Write-Host "Версия сигнатур $($status.AntivirusSignatureVersion), последнее обновление: $($status.AntivirusSignatureLastUpdated)"
}

function Start-SystemScan([int]$ScanType) {
    Write-Host 'Microsoft Defender выполняет проверку. Дождитесь результата.'
    $scan = Invoke-DefenderScan $ScanType
    if ($scan.ExitCode -eq 0 -and $scan.Output -match '(?m)^Scan finished\.\s*$' -and
        [string]::IsNullOrWhiteSpace($scan.Errors)) {
        Write-Host 'Проверка завершена. Defender не нашёл угроз либо успешно обработал обнаруженные угрозы.'
    } else {
        Write-Warning "Результат не подтверждён (код Defender $($scan.ExitCode)). Возможно, обнаружена угроза или произошла ошибка проверки."
    }
    Write-Host 'Подробнее: «Безопасность Windows» → «Защита от вирусов и угроз» → «Журнал защиты».'
}

function Invoke-Guard([string]$Action) {
    switch ($Action) {
        'Status' { Show-DefenderStatus }
        'Watch' {
            try { Watch-Folders }
            finally { [Console]::WriteLine('Наблюдение остановлено') }
        }
        'File' {
            if (!$Path) { throw 'Укажите файл с параметром -Path.' }
            Write-Host "Проверяем: $(Format-GuardPath $Path)"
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
        Write-Host 'Odyssey Saadi — защита компьютера от троянов'
        Write-Host 'GitHub: sadi-m'
    }
    while ($true) {
        Write-Host "`n1. Наблюдать за загрузками   2. Состояние Defender"
        Write-Host '3. Быстрая проверка   4. Полная проверка   0. Выход'
        $choice = Read-Host 'Выберите режим (Enter — начать наблюдение)'
        if ($null -eq $choice -or $choice -eq '0') { break }
        if ([string]::IsNullOrWhiteSpace($choice)) { $choice = '1' }
        $actions = @{ '1' = 'Watch'; '2' = 'Status'; '3' = 'Quick'; '4' = 'Full' }
        if (!$actions.ContainsKey($choice)) { continue }
        try {
            if ($choice -eq '1' -and !$AdditionalFolders.Count -and !$WithoutDownloads) {
                $folders = @(while ($true) {
                    $folder = Read-Host 'Путь к дополнительной папке (Enter без пути — начать наблюдение)'
                    if ([string]::IsNullOrWhiteSpace($folder)) { break }
                    $folder.Trim().Trim('"')
                })
                & {
                    $AdditionalFolders = $folders
                    Invoke-Guard 'Watch'
                }
            } else { Invoke-Guard $actions[$choice] }
        }
        catch { Write-Warning "Не удалось выполнить операцию. $_" }
    }
} else {
    try { Invoke-Guard $Mode }
    catch {
        Write-Warning "Не удалось выполнить операцию. $_"
        exit 1
    }
}
