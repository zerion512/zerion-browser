!macro NSIS_HOOK_PREINSTALL
  nsExec::ExecToLog 'taskkill /F /IM Zerion.exe /T'
  Sleep 450
!macroend

!macro NSIS_HOOK_POSTINSTALL
  WriteRegStr HKCU "Software\Classes\ZerionHTML" "" "Zerion HTML Document"
  WriteRegStr HKCU "Software\Classes\ZerionHTML\DefaultIcon" "" "$INSTDIR\Zerion.exe,0"
  WriteRegStr HKCU "Software\Classes\ZerionHTML\shell\open\command" "" '"$INSTDIR\Zerion.exe" "%1"'
  WriteRegStr HKCU "Software\Classes\zerion" "" "URL:Zerion Protocol"
  WriteRegStr HKCU "Software\Classes\zerion" "URL Protocol" ""
  WriteRegStr HKCU "Software\Classes\zerion\DefaultIcon" "" "$INSTDIR\Zerion.exe,0"
  WriteRegStr HKCU "Software\Classes\zerion\shell\open\command" "" '"$INSTDIR\Zerion.exe" "%1"'
  WriteRegStr HKCU "Software\Clients\StartMenuInternet\Zerion" "" "Zerion Browser"
  WriteRegStr HKCU "Software\Clients\StartMenuInternet\Zerion\DefaultIcon" "" "$INSTDIR\Zerion.exe,0"
  WriteRegStr HKCU "Software\Clients\StartMenuInternet\Zerion\shell\open\command" "" '"$INSTDIR\Zerion.exe"'
  WriteRegStr HKCU "Software\Clients\StartMenuInternet\Zerion\Capabilities" "ApplicationName" "Zerion"
  WriteRegStr HKCU "Software\Clients\StartMenuInternet\Zerion\Capabilities" "ApplicationDescription" "Zerion Secure Desktop Browser v2.3.0 (Zerion Studios)"
  WriteRegStr HKCU "Software\Clients\StartMenuInternet\Zerion\Capabilities" "ApplicationIcon" "$INSTDIR\Zerion.exe,0"
  WriteRegStr HKCU "Software\Clients\StartMenuInternet\Zerion\Capabilities\URLAssociations" "http" "ZerionHTML"
  WriteRegStr HKCU "Software\Clients\StartMenuInternet\Zerion\Capabilities\URLAssociations" "https" "ZerionHTML"
  WriteRegStr HKCU "Software\Clients\StartMenuInternet\Zerion\Capabilities\URLAssociations" "zerion" "zerion"
  WriteRegStr HKCU "Software\Clients\StartMenuInternet\Zerion\Capabilities\FileAssociations" ".htm" "ZerionHTML"
  WriteRegStr HKCU "Software\Clients\StartMenuInternet\Zerion\Capabilities\FileAssociations" ".html" "ZerionHTML"
  WriteRegStr HKCU "Software\RegisteredApplications" "Zerion" "Software\Clients\StartMenuInternet\Zerion\Capabilities"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\App Paths\Zerion.exe" "" "$INSTDIR\Zerion.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\App Paths\Zerion.exe" "Path" "$INSTDIR"
  WriteRegStr HKCU "Software\Zerion Studios\Zerion" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\Zerion Studios\Zerion" "Version" "2.3.0"
  RMDir /r "$LOCALAPPDATA\com.zerionstudios.zerion\EBWebView\Default\GPUCache"
  RMDir /r "$LOCALAPPDATA\com.zerionstudios.zerion\EBWebView\Default\Code Cache"
  RMDir /r "$LOCALAPPDATA\com.zerionstudios.zerion\EBWebView\ShaderCache"
  RMDir /r "$LOCALAPPDATA\com.zerionstudios.zerion\EBWebView\GrShaderCache"
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  nsExec::ExecToLog 'taskkill /F /IM Zerion.exe /T'
  Sleep 350
  DeleteRegValue HKCU "Software\RegisteredApplications" "Zerion"
  DeleteRegKey HKCU "Software\Clients\StartMenuInternet\Zerion"
  DeleteRegKey HKCU "Software\Classes\ZerionHTML"
  DeleteRegKey HKCU "Software\Classes\zerion"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\App Paths\Zerion.exe"
  DeleteRegKey HKCU "Software\Zerion Studios\Zerion"
!macroend
