@echo off
rem Puts the Hydra TEST kernel from this folder onto the Hydra USB stick. Right-click > Run as administrator.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0hydra-test-kernel.ps1"
