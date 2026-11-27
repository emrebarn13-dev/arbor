@echo off
"%~dp0Arbor.Service\Arbor.Service.exe" scan %*
exit /b %errorlevel%
