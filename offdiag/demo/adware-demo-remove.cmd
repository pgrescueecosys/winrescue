@echo off
setlocal
rem Enleve tout ce que adware-demo-install.cmd a pose, et rien d'autre.
title offdiag - retrait du faux adware

net session >nul 2>&1
if errorlevel 1 (
  echo Il faut les droits admin : clic droit, "Executer en tant qu'administrateur".
  goto fin
)
set "ETAT=%ProgramData%\offdiag-demo"
if not exist "%ETAT%\pose.txt" (
  echo Le faux adware n'est pas pose ici. Rien n'a ete modifie.
  goto fin
)
set "IS=HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
set "TCP=HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
set "RUN=Software\Microsoft\Windows\CurrentVersion\Run"
set "HOSTS=%SystemRoot%\System32\drivers\etc\hosts"

echo Retrait des entrees...
reg delete "HKCU\%RUN%" /v "qxvzkwpt" /f >nul 2>&1
reg delete "HKLM\%RUN%" /v "Windows Update Helper" /f >nul 2>&1
reg delete "HKLM\%RUN%" /v "Host Service" /f >nul 2>&1
reg delete "HKLM\%RUN%" /v "Demo Editor" /f >nul 2>&1
reg delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\charmap.exe" /v Debugger /f >nul 2>&1
schtasks /delete /tn "zqkvxjwp" /f >nul 2>&1
sc delete wkzqxvbj >nul 2>&1

echo Remise en place du proxy, du DNS et de hosts...
reg delete "%IS%" /v ProxyServer /f >nul 2>&1
reg delete "%IS%" /v ProxyEnable /f >nul 2>&1
reg delete "%TCP%" /v NameServer /f >nul 2>&1
if exist "%ETAT%\proxy.reg" reg import "%ETAT%\proxy.reg" >nul 2>&1
if exist "%ETAT%\tcpip.reg" reg import "%ETAT%\tcpip.reg" >nul 2>&1
if exist "%ETAT%\hosts.txt" copy /y "%ETAT%\hosts.txt" "%HOSTS%" >nul

echo Retrait des fichiers...
del /q "%LOCALAPPDATA%\xkqvbzjw\qxvzkwpt.exe" 2>nul
rmdir "%LOCALAPPDATA%\xkqvbzjw" 2>nul
del /q "%ProgramData%\scvhost.exe" 2>nul
del /q "%APPDATA%\facture.pdf.exe" 2>nul
del /q "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\Facture.lnk" 2>nul
del /q "%ProgramData%\wkzqxvbj\svchost.exe" 2>nul
rmdir "%ProgramData%\wkzqxvbj" 2>nul
del /q "%PUBLIC%\zqkvxjwp.exe" 2>nul
del /q "%ProgramFiles%\Demo Editor\DemoEditor.exe" 2>nul
rmdir "%ProgramFiles%\Demo Editor" 2>nul
del /q "%ETAT%\proxy.reg" "%ETAT%\tcpip.reg" "%ETAT%\hosts.txt" "%ETAT%\pose.txt" 2>nul
rmdir "%ETAT%" 2>nul

echo Fini. Redemarre la VM pour que le proxy et le DNS soient bien relus.

:fin
echo.
pause
exit /b
