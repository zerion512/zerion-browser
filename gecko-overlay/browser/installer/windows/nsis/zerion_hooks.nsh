!macro ZerionRegisterVaultHost
  StrCpy $R1 "$INSTDIR\zerion-vault-host.exe"
  StrCpy $R2 ""
  StrLen $R3 $R1
  StrCpy $R4 0
  zerion_esc_loop:
    IntCmp $R4 $R3 zerion_esc_done 0 zerion_esc_done
    StrCpy $R5 $R1 1 $R4
    StrCmp $R5 "\" 0 +3
      StrCpy $R2 "$R2\\"
      Goto +2
      StrCpy $R2 "$R2$R5"
    IntOp $R4 $R4 + 1
    Goto zerion_esc_loop
  zerion_esc_done:
  FileOpen $R0 "$INSTDIR\com.zerion.vault.json" w
  FileWrite $R0 '{$\r$\n'
  FileWrite $R0 '  "name": "com.zerion.vault",$\r$\n'
  FileWrite $R0 '  "description": "Zerion Vault Host",$\r$\n'
  FileWrite $R0 '  "path": "$R2",$\r$\n'
  FileWrite $R0 '  "type": "stdio",$\r$\n'
  FileWrite $R0 '  "allowed_extensions": ["zerion-vault@zerion.local"]$\r$\n'
  FileWrite $R0 '}$\r$\n'
  FileClose $R0
  WriteRegStr HKCU "Software\Mozilla\NativeMessagingHosts\com.zerion.vault" "" "$INSTDIR\com.zerion.vault.json"
!macroend

!macro ZerionUnregisterVaultHost
  DeleteRegKey HKCU "Software\Mozilla\NativeMessagingHosts\com.zerion.vault"
  Delete "$INSTDIR\com.zerion.vault.json"
!macroend
