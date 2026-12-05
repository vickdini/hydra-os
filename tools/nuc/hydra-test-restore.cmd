@echo off
rem Takes the Hydra TEST kernel off the Hydra USB stick again (the original comes back). Right-click > Run as administrator.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0hydra-test-kernel.ps1" -Restore
