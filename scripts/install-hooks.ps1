$ErrorActionPreference = "Stop"

$scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
Push-Location $scriptRoot
try {
    $repoRoot = (& git rev-parse --show-toplevel).Trim()
    if (-not $repoRoot) {
        Write-Error "Unable to resolve repository root."
        exit 1
    }
    Set-Location $repoRoot
    & git config core.hooksPath .githooks
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
    Write-Host "Configured core.hooksPath=.githooks for $repoRoot"
} finally {
    Pop-Location
}
