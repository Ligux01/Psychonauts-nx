@echo off
rem Psychonauts-NX: builds the Switch version from your own Steam copy of Psychonauts.
rem Double-click this file. Everything else is explained as it runs.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\setup\windows.ps1" %*
