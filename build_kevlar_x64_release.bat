@echo off
setlocal

set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"

set "TRIPLET=x64-windows"
set "VCPKG_INST=%ROOT%\vcpkg_installed"

set "MSBUILD_EXE="
set "VS_INSTALL="
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
    for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -requires Microsoft.Component.MSBuild -property installationPath`) do (
        set "VS_INSTALL=%%I"
    )
    for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -requires Microsoft.Component.MSBuild -find MSBuild\**\Bin\MSBuild.exe`) do (
        set "MSBUILD_EXE=%%I"
    )
)
if "%MSBUILD_EXE%"=="" set "MSBUILD_EXE=C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe"
if not exist "%MSBUILD_EXE%" (
    echo [ERROR] MSBuild.exe not found.
    exit /b 1
)

set "NEED_VCPKG=0"
if not exist "%VCPKG_INST%\%TRIPLET%\lib\unicorn.lib" set "NEED_VCPKG=1"
if not exist "%VCPKG_INST%\%TRIPLET%\lib\Zydis.lib" set "NEED_VCPKG=1"
if not exist "%VCPKG_INST%\%TRIPLET%\lib\Zycore.lib" set "NEED_VCPKG=1"

if "%NEED_VCPKG%"=="0" goto :vcpkg_ready
set "VCPKG_EXE="
if not "%VCPKG_ROOT%"=="" if exist "%VCPKG_ROOT%\vcpkg.exe" set "VCPKG_EXE=%VCPKG_ROOT%\vcpkg.exe"
if not defined VCPKG_EXE (
    for /f "usebackq delims=" %%I in (`where vcpkg.exe 2^>nul`) do (
        if not defined VCPKG_EXE set "VCPKG_EXE=%%I"
    )
)
if not defined VCPKG_EXE if exist "%SystemDrive%\vcpkg\vcpkg.exe" set "VCPKG_EXE=%SystemDrive%\vcpkg\vcpkg.exe"
if not defined VCPKG_EXE if defined VS_INSTALL if exist "%VS_INSTALL%\VC\vcpkg\vcpkg.exe" set "VCPKG_EXE=%VS_INSTALL%\VC\vcpkg\vcpkg.exe"
if not defined VCPKG_EXE (
    echo [ERROR] vcpkg.exe not found. Set VCPKG_ROOT, add vcpkg.exe to PATH, install under %SystemDrive%\vcpkg, or install VS2022 vcpkg component.
    exit /b 1
)
echo Installing unicorn + zydis ^(%TRIPLET%^) via "%VCPKG_EXE%"...
call "%VCPKG_EXE%" install --x-manifest-root="%ROOT%" --x-install-root="%VCPKG_INST%" --triplet=%TRIPLET%
if errorlevel 1 exit /b %errorlevel%
:vcpkg_ready

echo Building KEVLAR.sln ^(Release^|x64^)...
call "%MSBUILD_EXE%" "%ROOT%\KEVLAR.sln" /p:Configuration=Release /p:Platform=x64 /m
if errorlevel 1 exit /b %errorlevel%

if exist "%VCPKG_INST%\%TRIPLET%\bin\*.dll" (
    copy /Y "%VCPKG_INST%\%TRIPLET%\bin\*.dll" "%ROOT%\x64\Release\" >nul
    if errorlevel 1 exit /b %errorlevel%
)

echo Building zydis_vm_classifier.exe ^(Release^|x64^)...
call "%ROOT%\zydis_classifier\build_zydis_classifier.bat"
if errorlevel 1 exit /b %errorlevel%

echo Build output: "%ROOT%\x64\Release\KEVLAR.exe"
echo Build output: "%ROOT%\x64\Release\zydis_vm_classifier.exe"
exit /b 0
