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
        Assert-Equal (Test-Path -LiteralPath $fixture) $true 'Guard left the fixture in place'
        Compress-Archive -LiteralPath $fixture -DestinationPath $zip
        Move-Item -LiteralPath $zip -Destination $jar
        $archiveResult = Test-GuardFile $jar
        Show-FileResult $jar $archiveResult
        Assert-Equal $archiveResult.Verdict 'NoDetection' 'Live Defender, benign JAR archive'
    } finally { Remove-Item -LiteralPath $fixture,$zip,$jar -ErrorAction SilentlyContinue }
}
