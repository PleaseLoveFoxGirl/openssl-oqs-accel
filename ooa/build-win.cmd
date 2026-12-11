@echo off
setlocal
set "OOA_DIR=%~dp0"
if "%OOA_DIR:~-1%"=="\" set "OOA_DIR=%OOA_DIR:~0,-1%"
if not defined OOA_CMAKE set "OOA_CMAKE=C:\Program Files\CMake\bin\cmake.exe"
if not defined OOA_NINJA set "OOA_NINJA=C:\windows\ninja.exe"
if not defined OOA_VCVARS set "OOA_VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
call "%OOA_VCVARS%" || exit /b 1
"%OOA_CMAKE%" -S "%OOA_DIR%" -B "%OOA_DIR%\build-win" -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_MAKE_PROGRAM="%OOA_NINJA%" || exit /b 1
"%OOA_CMAKE%" --build "%OOA_DIR%\build-win" --parallel 4 || exit /b 1
"%OOA_CMAKE%" --build "%OOA_DIR%\build-win" --target test --parallel 1 || exit /b 1
exit /b 0
