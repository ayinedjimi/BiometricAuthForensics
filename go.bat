@echo off
echo ========================================
echo BiometricAuthForensics - Compilation
echo ========================================
echo.

where cl.exe >nul 2>&1
if %errorlevel% neq 0 (
    echo Initialisation Visual Studio...
    call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
)

echo Compilation en cours...
cl.exe /W4 /EHsc /std:c++17 /D_UNICODE /DUNICODE /O2 ^
    BiometricAuthForensics.cpp ^
    /Fe:BiometricAuthForensics.exe ^
    /link user32.lib advapi32.lib comctl32.lib wevtapi.lib winbio.lib ^
    /SUBSYSTEM:WINDOWS

if %errorlevel% equ 0 (
    echo.
    echo ========================================
    echo Compilation reussie!
    echo Executable: BiometricAuthForensics.exe
    echo ========================================
    del *.obj 2>nul
    echo.
    echo NOTE: Requiert Windows Hello configure
) else (
    echo.
    echo ========================================
    echo Erreur de compilation
    echo ========================================
)

pause
