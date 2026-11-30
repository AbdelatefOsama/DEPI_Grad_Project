@echo off
rem Checks what this AWS account allows. Double-click, or run from cmd. Read-only, except a test IAM role
rem and a test log group that are deleted immediately.
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0preflight.ps1" %*
pause
