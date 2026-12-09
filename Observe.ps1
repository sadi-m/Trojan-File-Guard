#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateRange(1, 2147483647)]
    [int]$TargetPid,
    [ValidateRange(250, 60000)]
    [int]$IntervalMilliseconds = 2000
)

$ErrorActionPreference = 'Stop'

function Get-ProcessSnapshot {
    $snapshot = @{}
    $processes = Get-CimInstance -ClassName Win32_Process -Property ProcessId,ParentProcessId,CreationDate,Name
    foreach ($process in $processes) {
        if ($process.CreationDate) {
            $snapshot[[int]$process.ProcessId] = @{
                Parent = [int]$process.ParentProcessId
                Birth = $process.CreationDate.ToUniversalTime().Ticks
                Name = $process.Name
            }
        }
    }
    return $snapshot
}

function Get-Descendants($Snapshot, [int]$Root) {
    $children = @{}
    foreach ($processId in $Snapshot.Keys) {
        $process = $Snapshot[$processId]
        $parent = $process.Parent
        if ($parent -eq $processId -or !$Snapshot.ContainsKey($parent) -or
            $Snapshot[$parent].Birth -gt $process.Birth) { continue }
        if (!$children.ContainsKey($parent)) { $children[$parent] = New-Object 'System.Collections.Generic.List[int]' }
        $children[$parent].Add($processId)
    }
    $visited = @{ $Root = $true }
    $pending = New-Object 'System.Collections.Generic.Stack[int]'
    $pending.Push($Root)
    while ($pending.Count) {
        $parent = $pending.Pop()
        foreach ($child in $children[$parent]) {
            if ($visited.ContainsKey($child)) { continue }
            $visited[$child] = $true
            $pending.Push($child)
            $process = $Snapshot[$child]
            [pscustomobject]@{
                Key = "$child/$($process.Birth)"
                ProcessId = $child
                Parent = $parent
                Name = $process.Name
                Birth = $process.Birth
            }
        }
    }
}

function Get-ProcessCpuSeconds([int]$ProcessId, [long]$Birth) {
    $process = $null
    try {
        $process = Get-Process -Id $ProcessId -ErrorAction Stop
        # CIM represents process creation time to microsecond precision.
        if ([Math]::Abs($process.StartTime.ToUniversalTime().Ticks - $Birth) -gt 9) { return $null }
        return $process.TotalProcessorTime.TotalSeconds
    } catch { return $null }
    finally { if ($process) { $process.Dispose() } }
}

function Measure-ProcessCpu($Previous, $TotalSeconds, [double]$Now) {
    $reading = @{
        Total = $TotalSeconds; Time = $Now; Streak = 0
        LastWarning = $Previous.LastWarning; Percent = $null
        Unavailable = $null -eq $TotalSeconds; Warn = $false
    }
    if ($reading.Unavailable -or $null -eq $Previous.Total) { return $reading }
    if ($TotalSeconds -lt $Previous.Total -or $Now -le $Previous.Time) {
        $reading.Unavailable = $true
        $reading.Total = $null
        return $reading
    }
    $reading.Percent = 100 * ($TotalSeconds - $Previous.Total) / ($Now - $Previous.Time)
    if ($reading.Percent -ge 80) {
        $reading.Streak = $Previous.Streak + 1
        if ($reading.Streak -ge 3 -and ($null -eq $reading.LastWarning -or $Now - $reading.LastWarning -ge 60)) {
            $reading.Warn = $true
            $reading.LastWarning = $Now
        }
    }
    return $reading
}

function Get-CpuReading($Previous, [int]$ProcessId, [long]$Birth, $Clock) {
    $total = Get-ProcessCpuSeconds $ProcessId $Birth
    $reading = Measure-ProcessCpu $Previous $total $Clock.Elapsed.TotalSeconds
    if ($reading.Unavailable -and !$Previous.Unavailable) {
        Write-Warning "Данные о загрузке процессора для PID $ProcessId недоступны."
    }
    if ($reading.Warn) {
        $percent = [Math]::Round($reading.Percent)
        Write-Warning "Высокая загрузка процессора у PID $ProcessId ($percent% одного логического ядра за последний интервал). Проверьте процесс в Диспетчере задач. Это предупреждение о производительности."
    }
    return $reading
}

function Get-RunSnapshot($Source) {
    $snapshot = @{}
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($Source.Hive, $Source.View)
    $key = $null
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $key = $base.OpenSubKey($Source.Location, $false)
        if ($null -eq $key) { return $snapshot }
        foreach ($name in $key.GetValueNames()) {
            # Compare a fingerprint in memory. Value data can contain private arguments.
            $data = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($null -eq $data) { continue }
            $kind = $key.GetValueKind($name)
            $serialized = ConvertTo-Json -Compress -InputObject @($kind.ToString(), $data)
            $snapshot[$name] = [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($serialized)))
        }
        return $snapshot
    } finally {
        if ($key) { $key.Dispose() }
        $base.Dispose()
        $sha.Dispose()
    }
}

function Get-StartupFolderSnapshot([string]$Folder) {
    $snapshot = @{}
    if ($Folder -notmatch '^[A-Za-z]:\\') { throw 'Папка автозагрузки не является локальной.' }
    $drive = New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($Folder))
    if ($drive.DriveType -notin @('Fixed', 'Removable')) { throw 'Папка автозагрузки находится на нелокальном диске.' }
    # Check ancestors top-down before listing the folder. A missing folder is an empty source.
    $ancestors = New-Object 'System.Collections.Generic.Stack[string]'
    $directory = New-Object IO.DirectoryInfo $Folder
    while ($directory) {
        $ancestors.Push($directory.FullName)
        $directory = $directory.Parent
    }
    while ($ancestors.Count) {
        $path = $ancestors.Pop()
        try { $item = Get-Item -LiteralPath $path -Force }
        catch [System.Management.Automation.ItemNotFoundException] { return $snapshot }
        if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Путь к папке автозагрузки содержит символическую ссылку или точку подключения.'
        }
    }
    foreach ($file in Get-ChildItem -LiteralPath $Folder -Force -File) {
        if ($file.Name -eq 'desktop.ini') { continue }
        $snapshot[$file.Name] = "$($file.Length):$($file.LastWriteTimeUtc.Ticks):$($file.CreationTimeUtc.Ticks):$($file.Attributes)"
    }
    return $snapshot
}

function Get-StartupSources {
    $location = 'Software\Microsoft\Windows\CurrentVersion'
    $machineViews = if ([Environment]::Is64BitOperatingSystem) { @('Registry64', 'Registry32') } else { @('Default') }
    foreach ($suffix in @('Run', 'RunOnce')) {
        @{ Label = "HKCU $suffix"; Hive = 'CurrentUser'; View = 'Default'; Location = "$location\$suffix" }
        foreach ($view in $machineViews) {
            @{ Label = "HKLM $suffix ($view)"; Hive = 'LocalMachine'; View = $view; Location = "$location\$suffix" }
        }
    }
    foreach ($name in @('Startup', 'CommonStartup')) {
        $folder = [Environment]::GetFolderPath($name, 'DoNotVerify')
        $label = if ($name -eq 'Startup') { 'Папка автозагрузки пользователя' } else { 'Общая папка автозагрузки' }
        @{ Label = $label; Folder = $folder }
    }
}

function Get-StartupChanges($Previous, $Current) {
    foreach ($name in $Current.Keys) {
        if (!$Previous.ContainsKey($name)) { @{ Action = 'added'; Name = $name } }
        elseif ($Previous[$name] -cne $Current[$name]) { @{ Action = 'changed'; Name = $name } }
    }
    foreach ($name in $Previous.Keys) {
        if (!$Current.ContainsKey($name)) { @{ Action = 'removed'; Name = $name } }
    }
}

function Start-Observation([int]$Root, [int]$PollMilliseconds) {
    $processes = Get-ProcessSnapshot
    if (!$processes.ContainsKey($Root)) { throw 'Выбранный процесс недоступен или уже завершился.' }
    $rootBirth = $processes[$Root].Birth
    $seen = @{}
    $cpu = @{}
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $rootKey = "$Root/$rootBirth"
    $cpu[$rootKey] = Get-CpuReading $null $Root $rootBirth $clock
    foreach ($child in Get-Descendants $processes $Root) {
        $seen[$child.Key] = $true
        $cpu[$child.Key] = Get-CpuReading $null $child.ProcessId $child.Birth $clock
    }
    $sources = @(Get-StartupSources)
    $previous = @{}
    $unavailable = @{}
    $processUnavailable = $false
    $actions = @{ added = 'запись добавлена'; changed = 'запись изменена'; removed = 'запись удалена' }

    Write-Host "Наблюдаем за PID $Root и автозагрузкой Windows. Для остановки нажмите Ctrl+C."
    Write-Host 'Изменения автозагрузки показываются отдельно от активности выбранного процесса.'
    while ($true) {
        foreach ($source in $sources) {
            $label = $source.Label
            try {
                if ($source.ContainsKey('Folder')) { $snapshot = Get-StartupFolderSnapshot $source.Folder }
                else { $snapshot = Get-RunSnapshot $source }
            } catch {
                if (!$unavailable.ContainsKey($label)) { Write-Warning "Источник «$label» недоступен. Изменения за это время могут быть пропущены." }
                $unavailable[$label] = $true
                continue
            }
            $unavailable.Remove($label)
            if ($previous.ContainsKey($label)) {
                foreach ($change in Get-StartupChanges $previous[$label] $snapshot) {
                    $name = ConvertTo-Json -Compress -InputObject $change.Name
                    Write-Host "Автозагрузка — $($actions[$change.Action]) ($label): $name. Запись может влиять на запуск программ при входе в систему."
                }
            }
            $previous[$label] = $snapshot
        }

        Start-Sleep -Milliseconds $PollMilliseconds
        if ($null -eq $rootBirth) { continue }
        try {
            $processes = Get-ProcessSnapshot
            $processUnavailable = $false
        } catch {
            if (!$processUnavailable) {
                Write-Warning 'Список процессов и данные о загрузке процессора недоступны. Новые дочерние процессы могут быть пропущены.'
                foreach ($reading in $cpu.Values) {
                    $reading.Total = $null
                    $reading.Unavailable = $true
                }
            }
            $processUnavailable = $true
            continue
        }
        if (!$processes.ContainsKey($Root) -or $processes[$Root].Birth -ne $rootBirth) {
            $rootBirth = $null
            $cpu.Clear()
            Write-Host 'Выбранный процесс завершился или стал недоступен. Продолжаем наблюдение за автозагрузкой.'
            continue
        }
        $current = @{}
        $currentCpu = @{ $rootKey = (Get-CpuReading $cpu[$rootKey] $Root $rootBirth $clock) }
        foreach ($child in Get-Descendants $processes $Root) {
            $current[$child.Key] = $true
            $currentCpu[$child.Key] = Get-CpuReading $cpu[$child.Key] $child.ProcessId $child.Birth $clock
            if (!$seen.ContainsKey($child.Key)) {
                $name = ConvertTo-Json -Compress -InputObject $child.Name
                Write-Host "Замечен дочерний процесс PID $($child.ProcessId) (родительский PID $($child.Parent)): $name. Проверьте незнакомые процессы. Программы могут запускать вспомогательные процессы."
            }
        }
        $seen = $current
        $cpu = $currentCpu
    }
}

if ($MyInvocation.InvocationName -eq '.') { return }
try { Start-Observation $TargetPid $IntervalMilliseconds }
catch {
    Write-Warning "Не удалось начать или продолжить наблюдение: $($_.Exception.Message)"
    exit 2
} finally {
    [Console]::WriteLine('Наблюдение остановлено')
}
