@echo off
setlocal enabledelayedexpansion

set "SCRIPT_DIR=%~dp0"
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
    echo [ERROR] vswhere.exe not found. Install Visual Studio 2022 Build Tools.
    exit /b 1
)

for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
    set "VS_PATH=%%i"
)
if not defined VS_PATH (
    echo [ERROR] Visual Studio 2022 with C++ x64 tools not found.
    exit /b 1
)

set "DIA_DIR=%VS_PATH%\DIA SDK"
if not exist "%DIA_DIR%\include\dia2.h" (
    echo [ERROR] DIA SDK not found at "%DIA_DIR%".
    exit /b 1
)

call "%VS_PATH%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 (
    echo [ERROR] Failed to initialize vcvars64.bat
    exit /b 1
)

if not exist "%SCRIPT_DIR%..\..\x64\Release" mkdir "%SCRIPT_DIR%..\..\x64\Release"
cl.exe /nologo /O2 /EHsc /std:c++20 /I"%DIA_DIR%\include" ^
    "%SCRIPT_DIR%pdb_layout.cpp" ^
    /Fe:"%SCRIPT_DIR%..\..\x64\Release\pdb_layout.exe" ^
    /link /LIBPATH:"%DIA_DIR%\lib\amd64" diaguids.lib ole32.lib oleaut32.lib
if errorlevel 1 exit /b 1

if exist "%DIA_DIR%\bin\amd64\msdia140.dll" (
    copy /Y "%DIA_DIR%\bin\amd64\msdia140.dll" "%SCRIPT_DIR%..\..\x64\Release\msdia140.dll" >nul
)

echo [OK] Built %SCRIPT_DIR%..\..\x64\Release\pdb_layout.exe
exit /b 0
