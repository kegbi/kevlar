@echo off
setlocal
set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
set "KEVLAR_ROOT=%ROOT%\.."
set "VCPKG_INST=%KEVLAR_ROOT%\vcpkg_installed\x64-windows"
set "OUT_DIR=%KEVLAR_ROOT%\x64\Release"

set "VSDEV="
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
    for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -property installationPath`) do (
        if exist "%%I\Common7\Tools\VsDevCmd.bat" set "VSDEV=%%I\Common7\Tools\VsDevCmd.bat"
    )
)
if "%VSDEV%"=="" set "VSDEV=C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\Tools\VsDevCmd.bat"
if not exist "%VSDEV%" (
    echo [ERROR] VsDevCmd.bat not found.
    exit /b 1
)

call "%VSDEV%" -arch=amd64 -no_logo >nul
if errorlevel 1 exit /b %errorlevel%
if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"

set "OBJ_FILE=%TEMP%\zydis_vm_classifier_%RANDOM%.obj"
cl.exe /nologo /std:c++20 /O2 /EHsc /I "%VCPKG_INST%\include" /I "%KEVLAR_ROOT%\libs" "%ROOT%\main.cpp" ^
    /Fe:"%OUT_DIR%\zydis_vm_classifier.exe" ^
    /Fo:"%OBJ_FILE%" ^
    /link /LIBPATH:"%VCPKG_INST%\lib" Zydis.lib Zycore.lib
set "CL_RC=%errorlevel%"
if exist "%OBJ_FILE%" del /q "%OBJ_FILE%" >nul 2>&1
exit /b %CL_RC%
