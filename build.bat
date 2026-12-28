@echo off
setlocal

cd /d "%~dp0"

echo [1/3] Building protoncli (release)...
cargo build --release
if errorlevel 1 (
    echo.
    echo Build failed!
    exit /b %errorlevel%
)

echo [2/3] Copying binary to build\protoncli.exe...
if not exist "build" mkdir "build"
copy /Y "target\release\protoncli.exe" "build\protoncli.exe" >nul
if errorlevel 1 (
    echo Failed to copy binary to build\protoncli.exe
    exit /b 1
)

echo [3/3] Updating PATH binary (%USERPROFILE%\.cargo\bin\protoncli.exe)...
if not exist "%USERPROFILE%\.cargo\bin" mkdir "%USERPROFILE%\.cargo\bin"
copy /Y "build\protoncli.exe" "%USERPROFILE%\.cargo\bin\protoncli.exe" >nul
if errorlevel 1 (
    echo Warning: Could not update %USERPROFILE%\.cargo\bin\protoncli.exe
) else (
    echo Installed to %USERPROFILE%\.cargo\bin\protoncli.exe
)

echo.
echo Done! Output: %~dp0build\protoncli.exe
endlocal
