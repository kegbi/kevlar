param(
    [int]$Jobs = 8
)

$ErrorActionPreference = "Stop"

if ($env:KEVLAR_SKIP_PREPUSH -eq "1") {
    Write-Host "pre-push: KEVLAR_SKIP_PREPUSH=1 set; skipping local CI checks."
    exit 0
}

$scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
Push-Location $scriptRoot
try {
    $repoRoot = (& git rev-parse --show-toplevel).Trim()
    if (-not $repoRoot) {
        Write-Error "Unable to resolve repository root."
        exit 1
    }
    Set-Location $repoRoot
    Write-Host "pre-push: checking CMakeLists.txt <-> KEVLAR.vcxproj <-> .filters parity..."
    $parityScript = @'
import re, sys
from pathlib import Path

root = Path(".")
cm = (root / "CMakeLists.txt").read_text(encoding="utf-8")
m = re.search(r"set\(KEVLAR_SOURCES\s+(.*?)\)", cm, re.S)
if not m:
    sys.exit("KEVLAR_SOURCES not found in CMakeLists.txt")
cmake_cpps = {
    line.strip().removeprefix("KEVLAR/").replace("/", "\\")
    for line in m.group(1).splitlines()
    if line.strip().endswith(".cpp")
}
vx = (root / "KEVLAR/KEVLAR.vcxproj").read_text(encoding="utf-8")
vx_cpps = {x.replace("/", "\\") for x in re.findall(r'<ClCompile Include="([^"]+)"', vx)}
fl = (root / "KEVLAR/KEVLAR.vcxproj.filters").read_text(encoding="utf-8")
fl_cpps = {x.replace("/", "\\") for x in re.findall(r'<ClCompile Include="([^"]+)"', fl)}
sync_n = vx.count("<ExceptionHandling>Sync</ExceptionHandling>")
async_n = vx.count("<ExceptionHandling>Async</ExceptionHandling>")
if not (cmake_cpps == vx_cpps == fl_cpps):
    sys.exit(f"Parity mismatch: cmake-vx={sorted(cmake_cpps - vx_cpps)} vx-cmake={sorted(vx_cpps - cmake_cpps)} vx-fl={sorted(vx_cpps - fl_cpps)} fl-vx={sorted(fl_cpps - vx_cpps)}")
if sync_n != 2 or async_n != 15:
    sys.exit(f"Unexpected ExceptionHandling counts: Sync={sync_n} Async={async_n}")
print(f"Parity OK: {len(cmake_cpps)} .cpp files, Sync={sync_n}, Async={async_n}")
'@
    $parityScript | & python -
    if ($LASTEXITCODE -ne 0) {
        Write-Error "pre-push: project file parity check failed."
        exit $LASTEXITCODE
    }

    if (-not (Test-Path (Join-Path $repoRoot "build\CMakeCache.txt"))) {
        Write-Host "pre-push: configuring vs2022-x64 preset..."
        & cmake --preset vs2022-x64
        if ($LASTEXITCODE -ne 0) {
            Write-Error "pre-push: CMake configure failed."
            exit $LASTEXITCODE
        }
    }

    Write-Host "pre-push: building vs2022-release preset..."
    & cmake --build --preset vs2022-release --parallel
    if ($LASTEXITCODE -ne 0) {
        Write-Error "pre-push: CMake Release build failed."
        exit $LASTEXITCODE
    }

    Write-Host "pre-push: running CTest (vs2022-release, --parallel $Jobs)..."
    & ctest --preset vs2022-release --output-on-failure --parallel $Jobs
    if ($LASTEXITCODE -ne 0) {
        Write-Error "pre-push: CTest failed. Fix failures before pushing."
        exit $LASTEXITCODE
    }

    Write-Host "pre-push: all KEVLAR CI checks passed."
} finally {
    Pop-Location
}
