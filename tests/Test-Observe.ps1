#requires -Version 5.1
param([switch]$Live)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\Observe.ps1') -TargetPid $PID

function Assert-True([bool]$Condition, [string]$Case) {
    if (!$Condition) { throw "FAIL $Case" }
    Write-Host "PASS $Case"
}

$tree = @{
    10 = @{ Parent = 1; Birth = 100; Name = 'root' }
    11 = @{ Parent = 10; Birth = 101; Name = 'child' }
    12 = @{ Parent = 11; Birth = 102; Name = 'grandchild' }
    13 = @{ Parent = 10; Birth = 99; Name = 'older-than-parent' }
    14 = @{ Parent = 99; Birth = 103; Name = 'unrelated' }
}
$observed = @(Get-Descendants $tree 10)
Assert-True ($observed.Count -eq 2 -and $observed[0].ProcessId -eq 11 -and $observed[1].Parent -eq 11) 'Process ancestry rejects stale and unrelated parent links'
$changes = @(Get-StartupChanges @{ Old = '1'; Updated = '1'; Stable = '0' } @{ New = '1'; Updated = '2'; Stable = '0' })
Assert-True ((@($changes | ForEach-Object { "$($_.Action) $($_.Name)" } | Sort-Object) -join ',') -eq 'added New,changed Updated,removed Old') 'Startup reports additions, modifications and removals'
$reading = $null
$warnings = @(foreach ($second in 0..64) {
    $reading = Measure-ProcessCpu $reading ($second * 2) $second
    if ($reading.Warn) { "$second/$($reading.Percent)" }
})
Assert-True (($warnings -join ',') -eq '3/200,63/200') 'CPU normalizes to one logical CPU, waits three samples and rate-limits warnings'
$missing = Measure-ProcessCpu $reading $null 65
$restored = Measure-ProcessCpu $missing 150 66
Assert-True ($missing.Unavailable -and !$missing.Warn -and $restored.Streak -eq 0) 'Unavailable CPU resets the measurement'

$directory = Join-Path ([IO.Path]::GetTempPath()) "Odyssey-observe-$([guid]::NewGuid())"
$fixture = Join-Path $directory 'example.txt'
try {
    Assert-True ((Get-StartupFolderSnapshot $directory).Count -eq 0) 'Missing startup folder is empty'
    [void](New-Item -ItemType Directory -Path $directory)
    Set-Content -LiteralPath $fixture -Value 'Harmless fixture'
    $previous = Get-StartupFolderSnapshot $directory
    Add-Content -LiteralPath $fixture -Value 'Metadata change'
    $current = Get-StartupFolderSnapshot $directory
    Assert-True ((Get-StartupChanges $previous $current).Action -eq 'changed') 'Temporary folder detects metadata changes'
} finally {
    Remove-Item -LiteralPath $fixture -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $directory -ErrorAction SilentlyContinue
}

if ($Live) {
    $child = Start-Process powershell.exe -ArgumentList '-NoProfile -Command Start-Sleep -Seconds 20' -WindowStyle Hidden -PassThru
    try {
        $actual = @(Get-Descendants (Get-ProcessSnapshot) $PID | Where-Object ProcessId -eq $child.Id)
        Assert-True ($actual.Count -eq 1 -and $actual[0].Parent -eq $PID) 'CIM observes the ordinary child process'
        $cpu = Get-ProcessCpuSeconds $child.Id $actual[0].Birth
        Assert-True ($null -ne $cpu -and $cpu -ge 0) 'Ordinary child process exposes a CPU time counter'
        Assert-True ($null -eq (Get-ProcessCpuSeconds $child.Id ($actual[0].Birth - 10))) 'CPU sampling refuses the wrong process identity'
        $sources = @(Get-StartupSources)
        foreach ($source in $sources) {
            if ($source.ContainsKey('Folder')) { $snapshot = Get-StartupFolderSnapshot $source.Folder }
            else { $snapshot = Get-RunSnapshot $source }
            Assert-True ($snapshot -is [hashtable]) "Read-only baseline for $($source.Label)"
        }
    } finally {
        if (!$child.HasExited) { Stop-Process -Id $child.Id }
        $child.Dispose()
    }
}
