@echo off
setlocal
set "OOA_DIR=%~dp0"
if "%OOA_DIR:~-1%"=="\" set "OOA_DIR=%OOA_DIR:~0,-1%"
if not defined OOA_ARCH set "OOA_ARCH=x64"
if not defined OOA_CONFIG set "OOA_CONFIG=Release"
if not defined OOA_CMAKE set "OOA_CMAKE=C:\Program Files\CMake\bin\cmake.exe"
if not defined OOA_VCVARS set "OOA_VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
if not defined OOA_WDK_ROOT set "OOA_WDK_ROOT=C:\Program Files (x86)\Windows Kits\10"
if defined OOA_WDK_VERSION if not exist "%OOA_WDK_ROOT%\Include\%OOA_WDK_VERSION%\km\ntddk.h" (
    echo OOA: invalid OOA_WDK_VERSION.& exit /b 2
)
if not defined OOA_WDK_VERSION for /d %%D in ("%OOA_WDK_ROOT%\Include\10.*") do if exist "%%~fD\km\ntddk.h" set "OOA_WDK_VERSION=%%~nxD"
if not defined OOA_WDK_VERSION (
    echo OOA: WDK kernel headers not found; install WDK, then rerun this script.
    exit /b 2
)
call "%OOA_VCVARS%" || exit /b 1
"%OOA_CMAKE%" -S "%OOA_DIR%\win-kernel" -B "%OOA_DIR%\build-win-kernel" -G "Visual Studio 18 2026" -A %OOA_ARCH% -T WindowsKernelModeDriver10.0 -DOOA_WDK_ROOT="%OOA_WDK_ROOT%" -DOOA_WDK_VERSION="%OOA_WDK_VERSION%" -DOOA_BUILD_CONSUMER_TEST=ON || exit /b 1
"%OOA_CMAKE%" --build "%OOA_DIR%\build-win-kernel" --config "%OOA_CONFIG%" --parallel 4 || exit /b 1
set "OOA_SYS=%OOA_DIR%\build-win-kernel\artifacts\%OOA_CONFIG%\ooa.sys"
set "OOA_LIB=%OOA_DIR%\build-win-kernel\artifacts\%OOA_CONFIG%\ooa_wdk_import.lib"
set "OOA_CONSUMER=%OOA_DIR%\build-win-kernel\artifacts\%OOA_CONFIG%\ooa_consumer.sys"
if not exist "%OOA_SYS%" (echo OOA: ooa.sys was not produced.& exit /b 1)
if not exist "%OOA_LIB%" (echo OOA: kernel import library was not produced.& exit /b 1)
if not exist "%OOA_CONSUMER%" (echo OOA: external consumer driver was not produced.& exit /b 1)
dumpbin /nologo /imports "%OOA_CONSUMER%" | findstr /r /c:" ooa.sys$" >nul || exit /b 1
dumpbin /nologo /imports "%OOA_CONSUMER%" | findstr /i /c:"ooa.dll" >nul && exit /b 1
dumpbin /nologo /headers "%OOA_SYS%" >nul || exit /b 1
dumpbin /nologo /exports "%OOA_SYS%" | findstr /c:"11 number of functions" >nul || exit /b 1
for %%S in (ooa_public_key_size ooa_secret_key_size ooa_ciphertext_size ooa_shared_secret_size ooa_keypair ooa_keypair_derand ooa_encapsulate ooa_encapsulate_derand ooa_decapsulate ooa_selftest ooa_windows_kernel_platform) do (
    dumpbin /nologo /exports "%OOA_SYS%" | findstr /r /c:" %%S$" >nul || exit /b 1
)
for %%S in (OOA_MLKEM OOA_K1600 OOA_KF1600 mlk_ keccak DriverEntry) do (
    dumpbin /nologo /exports "%OOA_SYS%" | findstr /i /c:"%%S" >nul && exit /b 1
)
for %%S in (OOA_MLKEM OOA_K1600 OOA_KF1600 mlk_) do (
    dumpbin /nologo /symbols "%OOA_SYS%" | findstr /i /c:"%%S" >nul && exit /b 1
)
for %%M in ("High Entropy Virtual Addresses" "Dynamic base" "NX compatible" "Control Flow Guard") do (
    dumpbin /nologo /headers "%OOA_SYS%" | findstr /c:"%%~M" >nul || exit /b 1
)
echo OOA: built ooa.sys and ooa_wdk_import.lib; 11 public exports, internals hidden.
exit /b 0
