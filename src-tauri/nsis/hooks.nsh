!macro NSIS_HOOK_POSTINSTALL
  WriteRegStr HKCU "Software\Classes\ZerionHTML" "" "Zerion HTML Document"
  WriteRegStr HKCU "Software\Classes\ZerionHTML\DefaultIcon" "" "$INSTDIR\Zerion.exe,0"
  WriteRegStr HKCU "Software\Classes\ZerionHTML\shell\open\command" "" '"$INSTDIR\Zerion.exe" "%1"'
  WriteRegStr HKCU "Software\Clients\StartMenuInternet\Zerion" "" "Zerion"
  WriteRegStr HKCU "Software\Clients\StartMenuInternet\Zerion\DefaultIcon" "" "$INSTDIR\Zerion.exe,0"
  WriteRegStr HKCU "Software\Clients\StartMenuInternet\Zerion\shell\open\command" "" '"$INSTDIR\Zerion.exe"'
  WriteRegStr HKCU "Software\Clients\StartMenuInternet\Zerion\Capabilities" "ApplicationName" "Zerion"
  WriteRegStr HKCU "Software\Clients\StartMenuInternet\Zerion\Capabilities" "ApplicationDescription" "Zerion Browser (Zerion Studios)"
  WriteRegStr HKCU "Software\Clients\StartMenuInternet\Zerion\Capabilities" "ApplicationIcon" "$INSTDIR\Zerion.exe,0"
  WriteRegStr HKCU "Software\Clients\StartMenuInternet\Zerion\Capabilities\URLAssociations" "http" "ZerionHTML"
  WriteRegStr HKCU "Software\Clients\StartMenuInternet\Zerion\Capabilities\URLAssociations" "https" "ZerionHTML"
  WriteRegStr HKCU "Software\Clients\StartMenuInternet\Zerion\Capabilities\FileAssociations" ".htm" "ZerionHTML"
  WriteRegStr HKCU "Software\Clients\StartMenuInternet\Zerion\Capabilities\FileAssociations" ".html" "ZerionHTML"
  WriteRegStr HKCU "Software\RegisteredApplications" "Zerion" "Software\Clients\StartMenuInternet\Zerion\Capabilities"
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  DeleteRegValue HKCU "Software\RegisteredApplications" "Zerion"
  DeleteRegKey HKCU "Software\Clients\StartMenuInternet\Zerion"
  DeleteRegKey HKCU "Software\Classes\ZerionHTML"
!macroend
