Unicode True
!include "MUI2.nsh"

Name "Zerion"
OutFile "${OUT_FILE}"
InstallDir "$LOCALAPPDATA\Zerion"
InstallDirRegKey HKCU "Software\Zerion" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma

VIProductVersion "4.0.6.0"
VIAddVersionKey "ProductName" "Zerion"
VIAddVersionKey "CompanyName" "Zerion"
VIAddVersionKey "FileDescription" "Zerion Setup"
VIAddVersionKey "FileVersion" "4.0.6.0"
VIAddVersionKey "ProductVersion" "4.0.6"
VIAddVersionKey "LegalCopyright" "Zerion"

!define MUI_ICON "${ICON_FILE}"
!define MUI_UNICON "${ICON_FILE}"
!define MUI_HEADERIMAGE
!define MUI_HEADERIMAGE_RIGHT
!define MUI_HEADERIMAGE_BITMAP "${HEADER_BMP}"
!define MUI_WELCOMEFINISHPAGE_BITMAP "${SIDEBAR_BMP}"
!define MUI_UNWELCOMEFINISHPAGE_BITMAP "${SIDEBAR_BMP}"
!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TITLE "Install Zerion"
!define MUI_WELCOMEPAGE_TEXT "Private desktop browser with encrypted DNS, fail-closed networking, and an offline hardware-backed vault.$\r$\n$\r$\nExisting profiles and Vault files are always preserved."
!define MUI_FINISHPAGE_RUN "$INSTDIR\zerion.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch Zerion"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Section "Zerion" SecMain
  SetOutPath "$INSTDIR"
  File /r "${DIST_DIR}\*.*"

  nsExec::ExecToStack '"$INSTDIR\zerion-updater.exe" --register-hosts --install-dir "$INSTDIR"'
  Pop $0
  Pop $1

  WriteRegStr HKCU "Software\Zerion" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Zerion" "DisplayName" "Zerion"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Zerion" "DisplayVersion" "4.0.6"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Zerion" "Publisher" "Zerion"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Zerion" "DisplayIcon" "$INSTDIR\zerion.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Zerion" "UninstallString" "$INSTDIR\Uninstall.exe"
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Zerion" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Zerion" "NoRepair" 1

  CreateDirectory "$SMPROGRAMS\Zerion"
  CreateShortcut "$SMPROGRAMS\Zerion\Zerion.lnk" "$INSTDIR\zerion.exe" "" "$INSTDIR\zerion.exe" 0
  CreateShortcut "$DESKTOP\Zerion.lnk" "$INSTDIR\zerion.exe" "" "$INSTDIR\zerion.exe" 0

  WriteUninstaller "$INSTDIR\Uninstall.exe"
SectionEnd

Section "Uninstall"
  nsExec::ExecToStack '"$INSTDIR\zerion-updater.exe" --unregister-hosts --install-dir "$INSTDIR"'
  Pop $0
  Pop $1

  DeleteRegKey HKCU "Software\Mozilla\NativeMessagingHosts\com.zerion.vault"
  DeleteRegKey HKCU "Software\Mozilla\NativeMessagingHosts\com.zerion.updater"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Zerion"
  DeleteRegKey HKCU "Software\Zerion"
  Delete "$DESKTOP\Zerion.lnk"
  RMDir /r "$SMPROGRAMS\Zerion"
  RMDir /r "$INSTDIR"
SectionEnd
