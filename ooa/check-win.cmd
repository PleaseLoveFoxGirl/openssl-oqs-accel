@echo off
setlocal
set "OOA_DIR=%~dp0"
if "%OOA_DIR:~-1%"=="\" set "OOA_DIR=%OOA_DIR:~0,-1%"
if not defined OOA_VCVARS set "OOA_VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
call "%OOA_VCVARS%" >nul || exit /b 1
set "ART=%OOA_DIR%\build-win\artifacts"
dumpbin /exports "%ART%\ooa.dll" || exit /b 1
dumpbin /exports "%ART%\ooa.dll" | findstr /c:"11 number of functions" >nul || exit /b 1
for %%S in (ooa_public_key_size ooa_secret_key_size ooa_ciphertext_size ooa_shared_secret_size ooa_keypair ooa_keypair_derand ooa_encapsulate ooa_encapsulate_derand ooa_decapsulate ooa_selftest ooa_default_platform) do (
    dumpbin /exports "%ART%\ooa.dll" | findstr /r /c:" %%S$" >nul || exit /b 1
)
for %%S in (OOA_MLKEM OOA_K1600 OOA_KF1600 mlk_ keccak) do (
    dumpbin /exports "%ART%\ooa.dll" | findstr /i /c:"%%S" >nul && exit /b 1
)
dumpbin /headers "%ART%\ooa.dll" | findstr /i /c:"High Entropy" >nul || exit /b 1
dumpbin /headers "%ART%\ooa.dll" | findstr /i /c:"Dynamic base" >nul || exit /b 1
dumpbin /headers "%ART%\ooa.dll" | findstr /i /c:"NX compatible" >nul || exit /b 1
dumpbin /headers "%ART%\ooa.dll" | findstr /i /c:"Guard" >nul || exit /b 1
for %%S in (OOA_MLKEM OOA_K1600 OOA_KF1600 mlk_) do (
    dumpbin /symbols "%ART%\ooa.dll" | findstr /i /c:"%%S" >nul && exit /b 1
)
exit /b 0
