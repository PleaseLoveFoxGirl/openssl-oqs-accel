@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "VS_ROOT=%~1"
if not defined VS_ROOT set "VS_ROOT=C:\Program Files\Microsoft Visual Studio\18\Community"
set "VSDEVCMD=%VS_ROOT%\Common7\Tools\VsDevCmd.bat"
set "NINJA=%VS_ROOT%\Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe"
if not exist "%VSDEVCMD%" (
    echo Visual Studio developer tools not found: %VSDEVCMD% 1>&2
    exit /b 1
)
set "VCVER="
if defined MSVC_VERSION set "VCVER=-vcvars_ver=%MSVC_VERSION%"
call "%VSDEVCMD%" -arch=x64 -host_arch=x64 %VCVER% >nul || exit /b 1
if not exist "%NINJA%" for %%I in (ninja.exe) do set "NINJA=%%~$PATH:I"
if not exist "%NINJA%" (
    echo Ninja not found in Visual Studio or PATH. 1>&2
    exit /b 1
)
where cmake >nul 2>nul || exit /b 1
set "BUILD_DIR=%CD%\build\windows-kernel-x64"
set "DRIVER_DIR=%CD%\dist\windows-x64\driver"
cmake -S "%CD%\kernel\windows" -B "%BUILD_DIR%" -G Ninja ^
    "-DCMAKE_MAKE_PROGRAM=%NINJA%" -DCMAKE_BUILD_TYPE=Release || exit /b 1
cmake --build "%BUILD_DIR%" || exit /b 1
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass ^
    -File "%CD%\scripts\audit-symbols.ps1" -BuildDir "%BUILD_DIR%" || exit /b 1
if not exist "%DRIVER_DIR%" mkdir "%DRIVER_DIR%" || exit /b 1
copy /y "%BUILD_DIR%\gm7.sys" "%DRIVER_DIR%\gm7.sys" >nul || exit /b 1
copy /y "%BUILD_DIR%\gm7.lib" "%DRIVER_DIR%\gm7_kernel.lib" >nul || exit /b 1
copy /y "%BUILD_DIR%\gm7_kernel.def" "%DRIVER_DIR%\gm7_kernel.def" >nul || exit /b 1
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass ^
    -File "%CD%\scripts\audit-symbols.ps1" -BuildDir "%DRIVER_DIR%" || exit /b 1
echo GM7 kernel driver built, not installed or loaded: %DRIVER_DIR%\gm7.sys
endlocal
