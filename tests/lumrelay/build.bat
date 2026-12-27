@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars32.bat" >nul
cd /d "%~dp0"
cl /nologo /O2 /W3 /EHsc /MT /D_CRT_SECURE_NO_WARNINGS relay_host.cpp /Fe:relay_host.exe
