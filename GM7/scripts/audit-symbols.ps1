param(
    [Parameter(Mandatory = $true)]
    [string]$BuildDir
)

$ErrorActionPreference = 'Stop'
$dumpbin = Get-Command dumpbin.exe -ErrorAction Stop
$dlls = @(Get-ChildItem -LiteralPath $BuildDir -File | Where-Object {
    $_.Extension -in @('.dll', '.sys')
})
if ($dlls.Count -eq 0) { throw "No DLL or SYS found in $BuildDir" }
foreach ($dll in $dlls) {
    if ($dll.BaseName -notin @('gm7', 'pqseal')) { throw "Unexpected binary: $($dll.FullName)" }
    if ($dll.Extension -eq '.sys') {
        $definition = Join-Path $BuildDir 'gm7_kernel.def'
    } else {
        $definition = Join-Path $PSScriptRoot "..\cmake\$($dll.BaseName).def"
    }
    $expected = @(Get-Content -LiteralPath $definition | ForEach-Object {
        if ($_ -match '^\s{4}([A-Za-z_]\w*)\s*$') { $Matches[1] }
    })
    if ($expected.Count -eq 0) { throw "Empty public export definition: $definition" }
    $result = (& $dumpbin.Source /exports $dll.FullName 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) { throw "dumpbin failed for $($dll.FullName): $result" }
    $actual = @($result -split "`r?`n" | ForEach-Object {
        if ($_ -match '^\s*\d+\s+[0-9A-F]+\s+[0-9A-F]+\s+([A-Za-z_]\w*)\s*$') { $Matches[1] }
    })
    $difference = @(Compare-Object $expected $actual)
    if ($difference.Count -ne 0 -or $actual.Count -ne $expected.Count) {
        throw "Public export mismatch: $($dll.FullName); expected=$($expected.Count), actual=$($actual.Count)"
    }
    if ($dll.Extension -eq '.sys') {
        $dependencies = (& $dumpbin.Source /dependents $dll.FullName 2>&1 | Out-String)
        if ($LASTEXITCODE -ne 0 -or $dependencies -match '(?i)msvcrt|ucrtbase|vcruntime|api-ms-win|kernel32|user32') {
            throw "User-mode CRT dependency in kernel driver: $($dll.FullName)"
        }
    }
    Write-Output "PASS public-only exports: $($dll.Name) ($($actual.Count) functions; internal symbols hidden)"
}
