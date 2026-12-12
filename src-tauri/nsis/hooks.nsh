!ifndef MUI_WELCOMEFINISHPAGE_BITMAP_STRETCH
  !define MUI_WELCOMEFINISHPAGE_BITMAP_STRETCH AspectFitHeight
!endif
!ifndef MUI_UNWELCOMEFINISHPAGE_BITMAP_STRETCH
  !define MUI_UNWELCOMEFINISHPAGE_BITMAP_STRETCH AspectFitHeight
!endif
!ifndef MUI_HEADERIMAGE_BITMAP_STRETCH
  !define MUI_HEADERIMAGE_BITMAP_STRETCH AspectFitHeight
!endif
!ifndef MUI_HEADERIMAGE_UNBITMAP_STRETCH
  !define MUI_HEADERIMAGE_UNBITMAP_STRETCH AspectFitHeight
!endif

!macro NSIS_HOOK_PREINSTALL
  nsExec::ExecToLog 'taskkill /F /IM kestrel-desktop.exe /T'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /IM kestrel-daemon.exe /T'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /IM openvpn.exe /T'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /IM sing-box.exe /T'
  Pop $0
  Sleep 500
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::ExecToLog 'taskkill /F /IM kestrel-desktop.exe /T'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /IM kestrel-daemon.exe /T'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /IM openvpn.exe /T'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /IM sing-box.exe /T'
  Pop $0
  Sleep 500
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ${If} ${FileExists} "$INSTDIR\resources\engines\openvpn-driver.msi"
    nsExec::ExecToLog 'cmd /c sc query tap0901 >nul 2>&1 || sc query ovpn-dco >nul 2>&1'
    Pop $0
    ${If} $0 != 0
      nsExec::ExecToLog 'msiexec /i "$INSTDIR\resources\engines\openvpn-driver.msi" /qn /norestart ADDLOCAL=Drivers,Drivers.TAPWindows6,Drivers.OvpnDco'
      Pop $0
      ${If} $0 != 0
        ; Fallback if Drivers.OvpnDco is disabled by MSI condition (e.g. older Windows 10)
        nsExec::ExecToLog 'msiexec /i "$INSTDIR\resources\engines\openvpn-driver.msi" /qn /norestart ADDLOCAL=Drivers,Drivers.TAPWindows6'
        Pop $0
      ${EndIf}
    ${EndIf}
  ${EndIf}
!macroend
