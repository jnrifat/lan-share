$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$checksumFile = Join-Path $root 'CHECKSUMS-SHA256.txt'
if (-not (Test-Path $checksumFile)) { throw 'CHECKSUMS-SHA256.txt was not found.' }

$failed = $false
Get-Content $checksumFile | ForEach-Object {
    if ($_ -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
        $expected = $Matches[1].ToLowerInvariant()
        $relative = $Matches[2].Trim()
        $path = Join-Path $root $relative
        if (-not (Test-Path $path)) {
            Write-Host "MISSING  $relative"
            $failed = $true
            return
        }
        $actual = (Get-FileHash -Algorithm SHA256 $path).Hash.ToLowerInvariant()
        if ($actual -eq $expected) {
            Write-Host "OK       $relative"
        } else {
            Write-Host "FAILED   $relative"
            $failed = $true
        }
    }
}
if ($failed) { exit 1 }
Write-Host 'All listed release checksums match.'
