@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\Common7\Tools\VsDevCmd.bat" -arch=x64 -host_arch=x64 >nul 2>&1
cl.exe /nologo /O2 /EHsc /W3 /MT sd-kernel-events.cpp /Fe:sd-kernel-events.exe /link /SUBSYSTEM:CONSOLE advapi32.lib iphlpapi.lib fwpuclnt.lib
