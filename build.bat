@echo off
REM ---------------------------------------------------------------
REM  Builds dist\WinScope.exe and dist\WinScopeTray.exe
REM  Needs Python 3.9+ on PATH. Does not need admin.
REM ---------------------------------------------------------------
setlocal

where python >nul 2>&1
if errorlevel 1 (
  echo.
  echo   Python was not found on PATH.
  echo   Install it from https://www.python.org/downloads/windows/
  echo   and tick "Add python.exe to PATH" in the installer.
  echo.
  exit /b 1
)

echo.
echo === Installing build dependencies ===
python -m pip install -r requirements.txt pyinstaller
if errorlevel 1 (
  echo.
  echo   Dependency install failed. See the messages above.
  exit /b 1
)

python make_appicon.py

set COMMON=--noconfirm --clean --onefile --icon winscope.ico ^
  --hidden-import winscope_ui --hidden-import winscope_tray ^
  --hidden-import winscope_eventlog --hidden-import winscope_classify ^
  --hidden-import winscope_watchers --hidden-import winscope_files --collect-submodules pystray

echo.
echo === Building WinScope.exe ===
python -m PyInstaller %COMMON% --console --name WinScope winscope.py
if errorlevel 1 (
  echo.
  echo   Build failed. See the messages above.
  exit /b 1
)

echo.
echo === Building WinScopeTray.exe (no console window) ===
REM Same program for the windows subsystem; it implies --tray.
python -m PyInstaller %COMMON% --noconsole --name WinScopeTray winscope.py
if errorlevel 1 (
  echo.
  echo   Tray build failed. WinScope.exe above is still usable with --tray.
)

echo.
echo ===============================================================
echo   Done.  Your apps are at:
echo     %CD%\dist\WinScope.exe       console
echo     %CD%\dist\WinScopeTray.exe   no console - double-click for the tray
echo.
echo   Most of WinScope works without administrator rights. The Security
echo   log (sign-ins, accounts) needs them: use "Restart as administrator"
echo   in the tray menu.
echo ===============================================================
echo.
endlocal
