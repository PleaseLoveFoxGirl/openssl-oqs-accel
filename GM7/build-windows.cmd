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
call "%VSDEVCMD%" -arch=x64 -host_arch=x64 >nul || exit /b 1
if not exist "%NINJA%" for %%I in (ninja.exe) do set "NINJA=%%~$PATH:I"
if not exist "%NINJA%" (
    echo Ninja not found in Visual Studio or PATH. 1>&2
    exit /b 1
)
where cmake >nul 2>nul || (echo CMake 3.20 or later is required. 1>&2 & exit /b 1)

set "BUILD_DIR=%CD%\build\windows-x64"
set "DIST_DIR=%CD%\dist\windows-x64"

cmake -S . -B "%BUILD_DIR%" -G Ninja ^
    "-DCMAKE_MAKE_PROGRAM=%NINJA%" ^
    -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON ^
    -DGM7_REQUIRE_PQSEAL=ON "-DOQS_ROOT=%OQS_ROOT%" "-DOPENSSL_ROOT_DIR=%OPENSSL_ROOT_DIR%" ^
    "-DCMAKE_INSTALL_PREFIX=%DIST_DIR%" || exit /b 1
cmake --build "%BUILD_DIR%" --config Release || exit /b 1
ctest --test-dir "%BUILD_DIR%" -C Release --output-on-failure || exit /b 1
cmake --install "%BUILD_DIR%" --config Release || exit /b 1
for %%F in (gm7.lib gm7_static.lib pqseal.lib pqseal_static.lib) do (
    if not exist "%DIST_DIR%\lib\%%F" (echo Missing import/static library: %%F 1>&2 & exit /b 1)
)
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass ^
    -File "%CD%\scripts\audit-symbols.ps1" -BuildDir "%BUILD_DIR%" || exit /b 1
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass ^
    -File "%CD%\scripts\audit-symbols.ps1" -BuildDir "%DIST_DIR%\bin" || exit /b 1

echo GM7 complete Windows artifacts: %DIST_DIR%
echo DLLs export only their documented public API; internal symbols are hidden.
echo Static .lib files retain normal link-time symbols.
endlocal
