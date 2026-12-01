#!/usr/bin/env pwsh
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$required = $env:CANDY_RUNTIME_H2_REAL_CORE_REQUIRED -eq '1'
$coreVolume = if ($env:CANDY_H2_CORE_VOLUME) { $env:CANDY_H2_CORE_VOLUME } else { 'candy-core-native-target' }
$coreImage = if ($env:CANDY_H2_CORE_IMAGE) { $env:CANDY_H2_CORE_IMAGE } else { 'candy-core-session:verify' }

function Skip-Or-Fail([string] $Message) {
    if ($required) {
        [Console]::Error.WriteLine("H2 real Core integration failed: $Message")
        exit 1
    }
    Write-Output "H2 real Core integration skipped: $Message"
    exit 0
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Skip-Or-Fail 'Docker is unavailable'
}
& docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Skip-Or-Fail 'Docker daemon is unavailable'
}
& docker volume inspect $coreVolume *> $null
if ($LASTEXITCODE -ne 0) {
    Skip-Or-Fail "Docker volume $coreVolume is unavailable"
}
& docker image inspect $coreImage *> $null
if ($LASTEXITCODE -ne 0) {
    Skip-Or-Fail "Docker image $coreImage is unavailable"
}

$requiredValue = if ($required) { '1' } else { '0' }
& docker run --rm --name "candy-h2-runtime-e2e-$PID" `
    --mount "type=bind,source=$repoRoot,target=/work,readonly" `
    --mount "type=volume,source=$coreVolume,target=/target,readonly" `
    --env CANDY_H2_INSIDE_CONTAINER=1 `
    --env "CANDY_RUNTIME_H2_REAL_CORE_REQUIRED=$requiredValue" `
    --workdir /work `
    $coreImage `
    sh /work/scripts/h2_real_core_integration_test.sh
exit $LASTEXITCODE
