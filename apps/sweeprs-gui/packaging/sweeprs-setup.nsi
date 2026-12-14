; NSIS Installer Script for sweeprs (Desktop GUI + CLI + TUI)
; Initiated by sandikodev — MIT OR Apache-2.0

!include "MUI2.nsh"

; Release workflow passes /DVERSION=<tag> /DTARGET=<triple> (see release.yml).
!ifndef VERSION
  !define VERSION "0.1.0"
!endif
!ifndef TARGET
  !define TARGET "x86_64-pc-windows-msvc"
!endif

Name "sweeprs ${VERSION}"
OutFile "../../../dist/sweeprs-setup-${VERSION}.exe"
Unicode True
InstallDir "$LOCALAPPDATA\Programs\sweeprs"
InstallDirRegKey HKCU "Software\sandikodev\sweeprs" "InstallDir"
RequestExecutionLevel user

!define MUI_ABORTWARNING
!define MUI_ICON "../assets/sweepy.ico"
!define MUI_UNICON "../assets/sweepy.ico"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\sweeprs-gui.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch sweeprs Desktop GUI"
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Section "sweeprs Core & Desktop" SecMain
  SetOutPath "$INSTDIR"

  File "../../../target/${TARGET}/release/sweeprs-gui.exe"
  File "../../../target/${TARGET}/release/sweeprs.exe"
  File "../../../target/${TARGET}/release/sweeprs-tui.exe"
  File "../../../README.md"
  File "../../../CATALOG.md"

  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Start Menu & Desktop Shortcuts
  CreateDirectory "$SMPROGRAMS\sweeprs"
  CreateShortcut "$SMPROGRAMS\sweeprs\sweeprs.lnk" "$INSTDIR\sweeprs-gui.exe" "" "$INSTDIR\sweeprs-gui.exe" 0
  CreateShortcut "$SMPROGRAMS\sweeprs\sweeprs Terminal UI.lnk" "$INSTDIR\sweeprs-tui.exe" "" "$INSTDIR\sweeprs-tui.exe" 0
  CreateShortcut "$SMPROGRAMS\sweeprs\Uninstall sweeprs.lnk" "$INSTDIR\Uninstall.exe"
  CreateShortcut "$DESKTOP\sweeprs.lnk" "$INSTDIR\sweeprs-gui.exe" "" "$INSTDIR\sweeprs-gui.exe" 0

  ; Add/Remove Programs metadata (current user)
  WriteRegStr HKCU "Software\sandikodev\sweeprs" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\sweeprs" "DisplayName" "sweeprs (Safe Disk Hygiene)"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\sweeprs" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\sweeprs" "DisplayIcon" "$INSTDIR\sweeprs-gui.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\sweeprs" "Publisher" "sandikodev"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\sweeprs" "DisplayVersion" "${VERSION}"
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\sweeprs" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\sweeprs" "NoRepair" 1
SectionEnd

Section "Uninstall"
  Delete "$DESKTOP\sweeprs.lnk"
  Delete "$SMPROGRAMS\sweeprs\sweeprs.lnk"
  Delete "$SMPROGRAMS\sweeprs\sweeprs Terminal UI.lnk"
  Delete "$SMPROGRAMS\sweeprs\Uninstall sweeprs.lnk"
  RMDir "$SMPROGRAMS\sweeprs"

  Delete "$INSTDIR\sweeprs-gui.exe"
  Delete "$INSTDIR\sweeprs.exe"
  Delete "$INSTDIR\sweeprs-tui.exe"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\CATALOG.md"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\sweeprs"
  DeleteRegKey HKCU "Software\sandikodev\sweeprs"
SectionEnd
