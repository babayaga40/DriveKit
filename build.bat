@echo off
setlocal

rem Make sure we're in a 64-bit MSVC environment regardless of which shell
rem this was launched from. If cl.exe isn't already on PATH as an x64
rem compiler, find Visual Studio via vswhere.exe (ships with every VS
rem installer since 2017) and import its x64 build environment.
if defined VSCMD_ARG_TGT_ARCH (
    if "%VSCMD_ARG_TGT_ARCH%"=="x64" goto :env_ready
)

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
    echo === Could not find vswhere.exe at "%VSWHERE%" ===
    echo === Falling back to whatever cl.exe is already on PATH - if this
    echo === isn't an x64 compiler, the build below may produce a 32-bit
    echo === drivekit.exe/dktrace.dll, which breaks "drivekit traceprogram".
    goto :env_ready
)

for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
    set "VSINSTALL=%%i"
)
if not defined VSINSTALL (
    echo === vswhere.exe found no VS install with the x64 VC tools component ===
    goto :env_ready
)

call "%VSINSTALL%\VC\Auxiliary\Build\vcvars64.bat"

:env_ready

rem Regenerate the build-number header from the current commit count before
rem every build, so the displayed version moves on its own with no manual
rem bump. The source tree being built from usually isn't a git checkout
rem itself (it lives in a bigger research folder) -- the real "official"
rem build always comes right after a commit+push anyway, so a separate,
rem up-to-date clone of origin/main elsewhere is just as accurate a source
rem for the count. Tried in order:
rem   1) a git checkout right here (works if that ever changes)
rem   2) DK_GIT_MIRROR below -- point this at that separate clone
rem      (remember to `git pull` it before building so the count is current)
rem Falls back to "?" if neither is available.
set "DK_GIT_MIRROR=c:\git\current_dk_build"

set "DK_BUILDNUM="
for /f "usebackq delims=" %%n in (`git rev-list --count HEAD 2^>nul`) do set "DK_BUILDNUM=%%n"
if not defined DK_BUILDNUM (
    if exist "%DK_GIT_MIRROR%\.git" (
        for /f "usebackq delims=" %%n in (`git --git-dir="%DK_GIT_MIRROR%\.git" rev-list --count HEAD 2^>nul`) do set "DK_BUILDNUM=%%n"
    )
)
if not defined DK_BUILDNUM set "DK_BUILDNUM=?"
> drivekit_buildnum.h echo #define DK_BUILD_NUMBER "%DK_BUILDNUM%"

echo === Building drivekit.exe ===
cl.exe drivekit.c ^
    drivekit_editor_embedded.c ^
    drivekit_functions.c ^
    win\traceprogram.c ^
    zlib\adler32.c zlib\crc32.c zlib\zutil.c ^
    zlib\inftrees.c zlib\inffast.c zlib\inflate.c zlib\uncompr.c ^
    zlib_decomp_stubs.c ^
    /I zlib /D ZLIB_DLL= ^
    /Fe:drivekit.exe
if errorlevel 1 goto fail

rem Also drop a build-dated copy alongside it (e.g. drivekit_26-12-30.exe)
rem so a build handed out for someone else to test (forum upload, etc.)
rem carries its build date right in the filename. drivekit.exe itself is
rem left in place untouched for anything that assumes that exact name.
for /f %%d in ('drivekit.exe --builddate') do set "DK_BUILD=%%d"
copy /y drivekit.exe "drivekit_%DK_BUILD%.exe" >nul
echo === Also saved as drivekit_%DK_BUILD%.exe ===

echo.
echo === Building drivekit_asm_editor.exe ===
cl.exe drivekit_asm_editor.c ^
    /Fe:drivekit_asm_editor.exe
if errorlevel 1 goto fail

echo.
echo === Building dktrace.dll ===
cl.exe /LD /O2 /W3 win\dktrace.c ^
    win\minhook\src\buffer.c ^
    win\minhook\src\hook.c ^
    win\minhook\src\trampoline.c ^
    win\minhook\src\hde\hde64.c ^
    /I win\minhook\include ^
    /Fe:dktrace.dll
if errorlevel 1 goto fail

echo.
echo === All targets built successfully ===
goto end

:fail
echo.
echo === Build failed ===
exit /b 1

:end
