# Fetch and verify the exact vendor commits in the shared manifest.
# Existing checkouts are never reset, cleaned or deleted. Set OOA_VENDOR_FETCH=1
# to refresh remotes; missing pinned objects are always fetched explicitly.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$manifest = Join-Path $PSScriptRoot 'vendors.tsv'

function Invoke-Git {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Arguments)
    $output = @(& git @Arguments)
    if ($LASTEXITCODE -ne 0) {
        throw "git $($Arguments -join ' ') failed with exit code $LASTEXITCODE"
    }
    return $output
}

function Get-GitText {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Arguments)
    $output = @(Invoke-Git @Arguments)
    return [string]::Join("`n", [string[]]$output).Trim()
}

if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw 'git is required' }
$lineNumber = 0
foreach ($line in [System.IO.File]::ReadLines($manifest)) {
    $lineNumber++
    if ($line -match '^\s*$' -or $line.StartsWith('#')) { continue }
    $fields = $line -split "`t", -1
    if ($fields.Count -lt 3 -or $fields.Count -gt 4) {
        throw "Malformed vendors.tsv line $lineNumber"
    }
    $path, $url, $sha = $fields[0..2]
    $branch = if ($fields.Count -eq 4) { $fields[3] } else { '' }
    if (-not $path -or -not $url -or $path.StartsWith('/') -or $path.Contains('..') -or $path.Contains('\')) {
        throw "Unsafe vendor path: $path"
    }
    if ($sha -notmatch '^[0-9a-f]{40}$') { throw "Invalid commit for ${path}: $sha" }
    $target = Join-Path $root $path
    Write-Host "==> $path" -ForegroundColor Cyan
    if (Test-Path -LiteralPath $target) {
        if (-not (Test-Path -LiteralPath $target -PathType Container)) { throw "Not a directory: $path" }
        $actualRoot = Get-GitText -C $target rev-parse --show-toplevel
        $expectedRoot = (Resolve-Path -LiteralPath $target).Path.Replace('\', '/')
        if ($actualRoot.Replace('\', '/') -ne $expectedRoot) { throw "Nested/non-independent checkout: $path" }
        $actualUrl = Get-GitText -C $target config --get remote.origin.url
        if ($actualUrl -cne $url) { throw "Origin mismatch: $path ($actualUrl != $url)" }
        $status = Get-GitText -C $target status --porcelain --untracked-files=all
        if ($status) { throw "Local changes preserved; refusing checkout: $path" }
        if ($env:OOA_VENDOR_FETCH -eq '1') { Invoke-Git -C $target fetch --no-tags --prune origin | Out-Host }
    } else {
        $parent = Split-Path -Parent $target
        if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
        $cloneArgs = @('clone', '--no-checkout', '--no-tags')
        if ($branch) { $cloneArgs += @('--branch', $branch) }
        $cloneArgs += @($url, $target)
        Invoke-Git @cloneArgs | Out-Host
    }
    $objectPresent = $true
    & git -C $target cat-file -e "$sha^{commit}" 2>$null
    if ($LASTEXITCODE -ne 0) { $objectPresent = $false }
    if (-not $objectPresent) {
        Invoke-Git -C $target fetch --no-tags origin $sha | Out-Host
        Invoke-Git -C $target cat-file -e "$sha^{commit}" | Out-Null
    }
    Invoke-Git -C $target checkout --detach $sha | Out-Host
    $actualSha = Get-GitText -C $target rev-parse HEAD
    if ($actualSha -cne $sha) { throw "Commit verification failed: $path ($actualSha != $sha)" }
    Write-Host "  verified $actualSha"
}
Write-Host 'All vendor checkouts match the locked commits.' -ForegroundColor Green
