# Repository license verification.
#
# Checks the dual-license declaration, both license texts, the NOTICE, crate
# metadata and the third-party inventory. It never downloads anything.
#
# Usage: pwsh -NoProfile -File scripts/check-licenses.ps1

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$expected = 'MIT OR Apache-2.0'
$errors = [System.Collections.Generic.List[string]]::new()

function Require-File([string]$name) {
    $path = Join-Path $root $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        $errors.Add("missing $name")
        return $null
    }
    return $path
}

$mitPath = Require-File 'LICENSE-MIT'
if ($mitPath) {
    $mit = Get-Content -LiteralPath $mitPath -Raw
    if ($mit -notmatch 'MIT License' -or $mit -notmatch 'Permission is hereby granted') {
        $errors.Add('LICENSE-MIT does not contain the MIT license text')
    }
}

$apachePath = Require-File 'LICENSE-APACHE'
if ($apachePath) {
    $apache = Get-Content -LiteralPath $apachePath -Raw
    if ($apache -notmatch 'Apache License' -or $apache -notmatch 'Version 2\.0') {
        $errors.Add('LICENSE-APACHE does not contain the Apache License 2.0 text')
    }
}

$noticePath = Require-File 'NOTICE'
if ($noticePath) {
    $notice = Get-Content -LiteralPath $noticePath -Raw
    if ($notice -notmatch 'MIT OR Apache-2\.0') {
        $errors.Add('NOTICE does not state the dual license')
    }
    if ($notice -notmatch 'Third-party') {
        $errors.Add('NOTICE does not separate third-party licenses')
    }
}

$workspace = Get-Content -LiteralPath (Join-Path $root 'Cargo.toml') -Raw
if ($workspace -notmatch [regex]::Escape("license = `"$expected`"")) {
    $errors.Add("workspace Cargo.toml does not declare license = `"$expected`"")
}

$readmePath = Require-File 'README.md'
if ($readmePath) {
    $readme = Get-Content -LiteralPath $readmePath -Raw
    if ($readme -notmatch [regex]::Escape($expected)) {
        $errors.Add("README.md does not state $expected")
    }
}

Push-Location $root
try {
    $metadata = cargo metadata --no-deps --locked --format-version 1 | ConvertFrom-Json
    foreach ($package in $metadata.packages) {
        if ($package.license -ne $expected) {
            $errors.Add("$($package.name) license is '$($package.license)', expected '$expected'")
        }
    }
}
finally {
    Pop-Location
}

$inventory = Join-Path $root 'docs/release/dependency-licenses.md'
if (-not (Test-Path -LiteralPath $inventory)) {
    $errors.Add('missing docs/release/dependency-licenses.md; third-party notices were lost')
}

if ($errors.Count -gt 0) {
    Write-Error ("license check failed:`n - " + ($errors -join "`n - "))
    exit 1
}
Write-Output "license check passed: $expected"
