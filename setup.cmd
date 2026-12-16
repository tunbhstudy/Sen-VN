@echo off
rem Install sen.exe from this clone: pass -FromClone <folder of setup.cmd> so the installer builds from source and links the plugin.
rem If the user picks another source (-Update, -BinarySource/-Source, -Repo, -FromClone), pass the arguments through unchanged.
rem PowerShell is called by its absolute path and without changing folder, so a powershell.cmd/.bat/.exe placed in the clone never runs.
setlocal
set "SEN_SETUP_PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "SEN_SETUP_FROM_CLONE=1"
for %%A in (%*) do (
    if /I "%%~A"=="-Update" set "SEN_SETUP_FROM_CLONE="
    if /I "%%~A"=="-BinarySource" set "SEN_SETUP_FROM_CLONE="
    if /I "%%~A"=="-Source" set "SEN_SETUP_FROM_CLONE="
    if /I "%%~A"=="-Repo" set "SEN_SETUP_FROM_CLONE="
    if /I "%%~A"=="-FromClone" set "SEN_SETUP_FROM_CLONE="
)
if defined SEN_SETUP_FROM_CLONE (
    "%SEN_SETUP_PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\install-sen.ps1" -FromClone "%~dp0." %*
) else (
    "%SEN_SETUP_PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\install-sen.ps1" %*
)
