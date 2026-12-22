@echo off
cls


rem 
rem One click: builds the Windows exe and the Linux AppImage.
rem   publish\win-x64\VirtualPasskeyFIDO_Win_x86_64.exe
rem   publish\VirtualPasskeyFIDO_Linux_x86_64.AppImage   (through WSL)
rem Needs: .NET 10 SDK on Windows. For the AppImage also WSL (the .NET SDK is installed inside WSL automatically). The Linux build bundles .NET, the Windows exe does not.
setlocal
cd /d "%~dp0"

call :clean

echo.
echo ===== [1/2] Windows x64 =====
dotnet publish src\VirtualPasskeyFIDO.App\VirtualPasskeyFIDO.App.csproj -c Release -r win-x64 -o publish\win-x64
if errorlevel 1 goto :fail
echo Built publish\win-x64\VirtualPasskeyFIDO_Win_x86_64.exe

echo.
echo ===== [2/2] Linux x64 AppImage =====
where wsl >nul 2>nul
if errorlevel 1 goto :nowsl
wsl bash -c "tr -d '\r' < build-wsl.sh > /tmp/vpf-build.sh && bash /tmp/vpf-build.sh"
if errorlevel 1 goto :fail
echo Built publish\VirtualPasskeyFIDO_Linux_x86_64.AppImage
goto :done

:nowsl
echo WSL was not found, so the Linux AppImage was skipped.
echo Install it with: wsl --install
goto :done

:fail
echo.
echo BUILD FAILED.
call :clean
exit /b 1

:done
call :clean
echo.
echo Done. Output is in the publish folder.
exit /b 0

:clean
for %%D in (src\VirtualPasskeyFIDO.App src\VirtualPasskeyFIDO.Core) do (
  if exist "%%D\bin" rmdir /s /q "%%D\bin"
  if exist "%%D\obj" rmdir /s /q "%%D\obj"
)
exit /b 0
