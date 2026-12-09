#requires -Version 5.1
param([switch]$Live)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\Guard.ps1')

function Assert-Equal($Actual, $Expected, $Case) {
    if ($Actual -ne $Expected) { throw "${Case}: expected '$Expected', got '$Actual'" }
    Write-Host "PASS $Case"
}

$filePath = 'C:\Downloads\пример с пробелами.jpg'
$clean = "Scan starting...`r`nScan finished.`r`nScanning $filePath found no threats."
$threat = "Scan starting...`r`nScan finished.`r`n- Scan result: 1 threat found."
$cases = @(
    @{ Name = 'Exact file and successful output'; Code = 0; Output = $clean; Errors = ''; Expected = 'NoDetection' }
    @{ Name = 'Detection with code 2'; Code = 2; Output = $threat; Errors = ''; Expected = 'Threat' }
    @{ Name = 'Detection with code 0'; Code = 0; Output = $threat; Errors = ''; Expected = 'Threat' }
    @{ Name = 'Unconfirmed exit with detection text'; Code = 9; Output = $threat; Errors = ''; Expected = 'Unknown' }
    @{ Name = 'Scanner error with detection text'; Code = 2; Output = $threat; Errors = 'access denied'; Expected = 'Unknown' }
    @{ Name = 'Code 0 alone'; Code = 0; Output = ''; Errors = ''; Expected = 'Unknown' }
    @{ Name = 'Code 2 alone'; Code = 2; Output = ''; Errors = ''; Expected = 'Unknown' }
    @{ Name = 'No stage completion'; Code = 0; Output = "Scanning $filePath found no threats."; Errors = ''; Expected = 'Unknown' }
    @{ Name = 'Wrong path'; Code = 0; Output = $clean.Replace($filePath, 'C:\Downloads\other.jpg'); Errors = ''; Expected = 'Unknown' }
    @{ Name = 'Error even with clean text'; Code = 0; Output = $clean; Errors = 'access denied'; Expected = 'Unknown' }
    @{ Name = 'Unrecognized output'; Code = 0; Output = 'Проверка завершена.'; Errors = ''; Expected = 'Unknown' }
    @{ Name = 'Conflicting output'; Code = 0; Output = "$clean`nSkipped by engine"; Errors = ''; Expected = 'Unknown' }
    @{ Name = 'Clean text with error exit code'; Code = 2; Output = $clean; Errors = ''; Expected = 'Unknown' }
)
foreach ($case in $cases) {
    $scan = @{ ExitCode = $case.Code; Output = $case.Output; Errors = $case.Errors }
    Assert-Equal (Get-FileVerdict $scan $filePath) $case.Expected $case.Name
}
Assert-Equal (Get-DefenderFailure @{ Output = 'Scan failed, hr=0x80070005'; Errors = ''; ExitCode = 2 }) 'Defender сообщил об ошибке доступа. Проверьте права на чтение файла и повторите проверку.' 'Explicit Defender failure reason'
Assert-Equal ((Get-DefenderFailure @{ Output = 'Unfamiliar output C:\Other\skipped.txt'; Errors = ''; ExitCode = 2 }) -match 'Причина не установлена' ) $true 'Unknown failure remains unknown'
Assert-Equal ((Get-DefenderFailure @{ Output = 'Unfamiliar output C:\Other\private.txt'; Errors = ''; ExitCode = 2 }) -match 'private.txt') $false 'Unrelated path stays out of failure details'

$named = @"
============LIST OF DETECTED THREATS============
------------ Threat information ------------
Threat     : Test:Win32/Odyssey.First!X
Resources  : 1 total
    file   : C:\Other\private.txt
------------ Threat information ------------
Threat     : Test:Win32/Odyssey.Sample!X
Resources  : 2 total
    file   : $filePath
    file   : $filePath
------------ Threat information ------------
Threat     : http://private.invalid/a
Resources  : 1 total
    file   : $filePath
================================================
"@
$names = @(Get-DefenderThreatNames $named $filePath)
Assert-Equal ($names -join ',') 'Test:Win32/Odyssey.Sample!X' 'Only deduplicated names linked to the requested file are returned'
Assert-Equal (Get-FileVerdict @{ Output = $named; ExitCode = 2; Errors = '' } $filePath) 'Threat' 'Defender resources confirm detection'
Assert-Equal @(Get-DefenderThreatNames $threat $filePath).Count 0 'A detection count alone does not provide a name'
Assert-Equal @(Get-DefenderThreatNames ($named.Replace($filePath, "$filePath.bak")) $filePath).Count 0 'Different path is not a match'
Assert-Equal @(Get-DefenderThreatNames ($named.Replace('Resources  : 2 total', 'Resources unknown')) $filePath).Count 0 'Files outside a recognized resources listing are not attributed'

$soundSetting = $env:ODYSSEY_NO_SOUND
try {
    $env:ODYSSEY_NO_SOUND = '0'
    $played = New-Object 'System.Collections.Generic.List[string]'
    Invoke-ThreatSound -PlayTone { $played.Add('tone') } -Pause { $played.Add('pause') }
    Assert-Equal ($played -join ',') 'tone,pause,tone,pause,tone' 'Three short tones separated by pauses'
    $env:ODYSSEY_NO_SOUND = '1'
    $played.Clear()
    Invoke-ThreatSound -PlayTone { $played.Add('tone') } -Pause { $played.Add('pause') }
    Assert-Equal $played.Count 0 'Mute setting suppresses all tones'
} finally { $env:ODYSSEY_NO_SOUND = $soundSetting }

& {
    $calls = New-Object 'System.Collections.Generic.List[string]'
    function Invoke-ThreatSound { $calls.Add('alert') }
    foreach ($case in @('NoDetection', 'Retry', 'Unknown', 'Threat')) {
        Show-FileResult $filePath @{ Verdict = $case; Detail = 'Подставной результат.' } 6>$null
    }
    Assert-Equal $calls.Count 1 'Only the confirmed threat requests audio'
}

$state = Join-Path ([IO.Path]::GetTempPath()) "odyssey-cache-$([guid]::NewGuid()).txt"
try {
    $key = Get-VersionKey $filePath '123:456:789'
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    Write-WatchState $state @{ $key = $now }
    Write-WatchState $state @{ $key = $now }
    Assert-Equal (Read-WatchState $state)[$key] $now 'Local state survives reopen and replacement'
    Assert-Equal ((Get-Content -LiteralPath $state -Raw) -match 'Downloads|example|.jpg') $false 'Local state contains no filenames'
    Assert-Equal ((Get-VersionKey $filePath '123:457:789') -eq $key) $false 'Changed version has a different cache key'
} finally { Remove-Item -LiteralPath $state -ErrorAction SilentlyContinue }

if ($Live) {
    $base = Join-Path ([IO.Path]::GetTempPath()) "Одиссей $([guid]::NewGuid())"
    $fixture = "$base.txt"
    $zip = "$base.zip"
    $jar = "$base.jar"
    try {
        Set-Content -LiteralPath $fixture -Value 'Harmless text fixture.'
        $held = [IO.File]::Open($fixture, 'Open', 'Write', 'None')
        try { Assert-Equal (Test-GuardFile $fixture).Verdict 'Retry' 'Writer lock' }
        finally { $held.Dispose() }
        Assert-Equal (Test-GuardFile $fixture 'outdated-stamp').Verdict 'Retry' 'Changed since observation'
        $result = Test-GuardFile $fixture
        Show-FileResult $fixture $result
        Assert-Equal $result.Verdict 'NoDetection' 'Live Defender, Unicode and spaces'
        Add-Content -LiteralPath $fixture -Value 'Changed after Defender returned.'
        Assert-Equal (Confirm-GuardResult $fixture $result).Verdict 'Retry' 'Discard an outdated Defender result before reporting'
        Assert-Equal (Test-Path -LiteralPath $fixture) $true 'Guard left the fixture in place'
        Compress-Archive -LiteralPath $fixture -DestinationPath $zip
        Move-Item -LiteralPath $zip -Destination $jar
        $archiveResult = Test-GuardFile $jar
        Show-FileResult $jar $archiveResult
        Assert-Equal $archiveResult.Verdict 'NoDetection' 'Live Defender, benign JAR archive'
    } finally { Remove-Item -LiteralPath $fixture,$zip,$jar -ErrorAction SilentlyContinue }
}
