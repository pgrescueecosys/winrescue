@echo off
title Finir la reparation du demarrage
rem Depose par bootfix, qui a refait le menu de demarrage de ce Windows.
if "%~1"=="admin" goto admin
fltmc >nul 2>&1
if not errorlevel 1 goto admin
powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath '%~f0' -ArgumentList admin"
exit /b

:admin
echo Le demarrage de ce Windows a ete repare.
echo Il reste deux reglages a remettre.
echo.
echo 1. Environnement de recuperation (depannage au demarrage)
reagentc /enable
set RE=%errorlevel%
echo.
echo 2. Veille prolongee et demarrage rapide
echo    Reponds N si un Linux est installe sur ce PC, ou en cas de doute :
echo    N ne change rien au reglage actuel.
choice /c ON /m "Les activer"
if errorlevel 2 goto fin
powercfg /hibernate on

:fin
echo.
if not "%RE%"=="0" goto rate
rem Tout sur une ligne : une fois efface, ce fichier ne peut plus etre lu.
rem L'effacement vient avant la pause : fermer la fenetre ne l'empeche pas.
del "%~f0" & echo Termine. Ce fichier s'est efface du bureau. & pause & exit

:rate
echo L'environnement de recuperation n'a pas pu etre remis : voir le message plus haut.
echo Windows fonctionne sans. Ce fichier reste la pour reessayer.
pause
