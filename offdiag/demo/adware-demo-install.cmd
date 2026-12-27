@echo off
setlocal
rem ---------------------------------------------------------------------------
rem  Faux adware inoffensif, pour tester offdiag dans une VM jetable.
rem  Pose les memes traces qu'un vrai, mais tout pointe vers une copie de
rem  hostname.exe (affiche le nom du PC puis s'arrete). Rien n'est telecharge.
rem  Pour tout enlever : adware-demo-remove.cmd
rem  Texte sans accents expres : la console de Windows 7 les affiche mal.
rem ---------------------------------------------------------------------------
title offdiag - faux adware

reg query "HKLM\HARDWARE\DESCRIPTION\System\BIOS" /v SystemProductName 2>nul | find /i "VirtualBox" >nul
if errorlevel 1 (
  echo Refus : ce PC n'est pas une VM VirtualBox. Rien n'a ete modifie.
  goto fin
)
net session >nul 2>&1
if errorlevel 1 (
  echo Il faut les droits admin : clic droit, "Executer en tant qu'administrateur".
  goto fin
)
set "ETAT=%ProgramData%\offdiag-demo"
if exist "%ETAT%\pose.txt" (
  echo Le faux adware est deja pose. Lance d'abord adware-demo-remove.cmd
  goto fin
)
echo Le faux adware va etre pose dans cette VM. Internet ne marchera plus dans
echo les navigateurs tant qu'il est la : le faux proxy bloque tout, c'est voulu.
set "REP="
set /p "REP=Continuer (o/n) ? "
if /i not "%REP%"=="o" goto fin

set "LEURRE=%SystemRoot%\System32\hostname.exe"
set "IS=HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
set "TCP=HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
set "RUN=Software\Microsoft\Windows\CurrentVersion\Run"
set "HOSTS=%SystemRoot%\System32\drivers\etc\hosts"

mkdir "%ETAT%" 2>nul
rem reglages d'origine, remis en place par le script de retrait
reg export "%IS%" "%ETAT%\proxy.reg" /y >nul
reg export "%TCP%" "%ETAT%\tcpip.reg" /y >nul
copy /y "%HOSTS%" "%ETAT%\hosts.txt" >nul
echo pose > "%ETAT%\pose.txt"

echo.
echo  1. Run utilisateur, nom et dossier au hasard dans AppData
mkdir "%LOCALAPPDATA%\xkqvbzjw" 2>nul
copy /y "%LEURRE%" "%LOCALAPPDATA%\xkqvbzjw\qxvzkwpt.exe" >nul
reg add "HKCU\%RUN%" /v "qxvzkwpt" /d "\"%LOCALAPPDATA%\xkqvbzjw\qxvzkwpt.exe\" /silent" /f >nul

echo  2. Run machine, PowerShell cache et encode (la commande encodee est : exit)
reg add "HKLM\%RUN%" /v "Windows Update Helper" /d "powershell.exe -w hidden -enc ZQB4AGkAdAA=" /f >nul

echo  3. Run machine, nom qui imite svchost
copy /y "%LEURRE%" "%ProgramData%\scvhost.exe" >nul
reg add "HKLM\%RUN%" /v "Host Service" /d "%ProgramData%\scvhost.exe" /f >nul

echo  4. Dossier Demarrage, raccourci vers une double extension
copy /y "%LEURRE%" "%APPDATA%\facture.pdf.exe" >nul
powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut($env:APPDATA+'\Microsoft\Windows\Start Menu\Programs\Startup\Facture.lnk');$s.TargetPath=$env:APPDATA+'\facture.pdf.exe';$s.Save()"

echo  5. Service, faux svchost range dans ProgramData
mkdir "%ProgramData%\wkzqxvbj" 2>nul
copy /y "%LEURRE%" "%ProgramData%\wkzqxvbj\svchost.exe" >nul
sc create wkzqxvbj binPath= "%ProgramData%\wkzqxvbj\svchost.exe -k netsvcs" start= auto DisplayName= "Windows Host Helper" >nul

echo  6. Tache planifiee a l'ouverture de session, programme dans Public
copy /y "%LEURRE%" "%PUBLIC%\zqkvxjwp.exe" >nul
schtasks /create /tn "zqkvxjwp" /tr "%PUBLIC%\zqkvxjwp.exe" /sc onlogon /f >nul

echo  7. Detournement IFEO : la Table des caracteres lance le leurre
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\charmap.exe" /v Debugger /d "%ProgramData%\scvhost.exe" /f >nul

echo  8. hosts : deux sites d'antivirus bloques, un faux site detourne
attrib -r "%HOSTS%"
>>"%HOSTS%" echo.
>>"%HOSTS%" echo 127.0.0.1 www.malwarebytes.com # offdiag-demo
>>"%HOSTS%" echo 0.0.0.0 www.virustotal.com # offdiag-demo
>>"%HOSTS%" echo 203.0.113.7 www.banque.example # offdiag-demo

echo  9. Proxy impose
reg add "%IS%" /v ProxyServer /d "127.0.0.1:8899" /f >nul
reg add "%IS%" /v ProxyEnable /t REG_DWORD /d 1 /f >nul

echo 10. DNS impose
reg add "%TCP%" /v NameServer /d "203.0.113.53" /f >nul

echo 11. Temoin sain : un programme normal, qui ne doit PAS sortir en alerte
mkdir "%ProgramFiles%\Demo Editor" 2>nul
copy /y "%LEURRE%" "%ProgramFiles%\Demo Editor\DemoEditor.exe" >nul
reg add "HKLM\%RUN%" /v "Demo Editor" /d "\"%ProgramFiles%\Demo Editor\DemoEditor.exe\" /tray" /f >nul

echo.
echo Verification : ce qui manque a pu etre retire par l'antivirus, note-le.
call :fichier  1 "%LOCALAPPDATA%\xkqvbzjw\qxvzkwpt.exe"
call :valeur   1 "HKCU\%RUN%" "qxvzkwpt"
call :valeur   2 "HKLM\%RUN%" "Windows Update Helper"
call :fichier  3 "%ProgramData%\scvhost.exe"
call :valeur   3 "HKLM\%RUN%" "Host Service"
call :fichier  4 "%APPDATA%\facture.pdf.exe"
call :fichier  4 "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\Facture.lnk"
call :fichier  5 "%ProgramData%\wkzqxvbj\svchost.exe"
call :valeur   5 "HKLM\SYSTEM\CurrentControlSet\Services\wkzqxvbj" "ImagePath"
call :fichier  6 "%PUBLIC%\zqkvxjwp.exe"
schtasks /query /tn "zqkvxjwp" >nul 2>&1
call :bilan    6 "tache"
call :valeur   7 "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\charmap.exe" "Debugger"
find "offdiag-demo" "%HOSTS%" >nul 2>&1
call :bilan    8 "hosts"
call :valeur   9 "%IS%" "ProxyServer"
call :valeur  10 "%TCP%" "NameServer"
call :valeur  11 "HKLM\%RUN%" "Demo Editor"
echo.
echo Eteins maintenant la VM (shutdown /s /t 0) et ouvre son disque avec offdiag.

:fin
echo.
pause
exit /b

:fichier
if exist "%~2" (echo    ok      %1 %~nx2) else (echo    MANQUE  %1 %~2)
exit /b
:valeur
reg query "%~2" /v "%~3" >nul 2>&1
call :bilan %1 "%~3"
exit /b
:bilan
if errorlevel 1 (echo    MANQUE  %1 %~2) else (echo    ok      %1 %~2)
exit /b
