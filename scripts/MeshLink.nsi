Unicode true
!include "FileFunc.nsh"
!ifndef STAGE
  !error "Provide /DSTAGE=<staged files path>"
!endif
!ifndef OUTPUT
  !error "Provide /DOUTPUT=<setup output path>"
!endif
Name "MeshLink"
OutFile "${OUTPUT}"
InstallDir "$LOCALAPPDATA\Programs\MeshLink"
RequestExecutionLevel user
SetCompressor /SOLID lzma
Page directory
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

Section "MeshLink"
  SetShellVarContext current
  SetOutPath "$INSTDIR"
  ClearErrors
  File "${STAGE}\*.*"
  IfErrors 0 +3
    SetErrorLevel 1
    Abort "Cannot write MeshLink files; close running MeshLink processes and retry."
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/MLPORTABLE" $R1
  IfErrors 0 portable_done
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKCU "Software\Classes\meshlink" "" "URL:MeshLink invitation"
  WriteRegStr HKCU "Software\Classes\meshlink" "URL Protocol" ""
  WriteRegStr HKCU "Software\Classes\meshlink\DefaultIcon" "" '"$INSTDIR\MeshLink.exe",0'
  WriteRegStr HKCU "Software\Classes\meshlink\shell\open\command" "" '"$INSTDIR\MeshLink.exe" "%1"'
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\MeshLink" "DisplayName" "MeshLink"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\MeshLink" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\MeshLink" "InstallLocation" "$INSTDIR"
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\MeshLink" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\MeshLink" "NoRepair" 1
  CreateDirectory "$SMPROGRAMS\MeshLink"
  CreateShortcut "$SMPROGRAMS\MeshLink\MeshLink.lnk" "$INSTDIR\MeshLink.exe"
portable_done:
SectionEnd

Section "Uninstall"
  SetShellVarContext current
  ReadRegStr $0 HKCU "Software\Classes\meshlink\shell\open\command" ""
  StrCmp $0 '"$INSTDIR\MeshLink.exe" "%1"' 0 +2
    DeleteRegKey HKCU "Software\Classes\meshlink"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\MeshLink"
  Delete "$SMPROGRAMS\MeshLink\MeshLink.lnk"
  RMDir "$SMPROGRAMS\MeshLink"
  Delete "$INSTDIR\MeshLink.exe"
  Delete "$INSTDIR\mesh-agent.exe"
  Delete "$INSTDIR\mesh-relay.exe"
  Delete "$INSTDIR\n2n-supernode.exe"
  Delete "$INSTDIR\controller.exe"
  Delete "$INSTDIR\wintun.dll"
  Delete "$INSTDIR\WINTUN-LICENSE.txt"
  Delete "$INSTDIR\SMOLTCP-LICENSE.txt"
  Delete "$INSTDIR\ROOM_V2.md"
  Delete "$INSTDIR\L2_BRIDGE.md"
  Delete "$INSTDIR\prepare-ethernet-tap.ps1"
  Delete "$INSTDIR\prepare-ethernet-bridge.ps1"
  Delete "$INSTDIR\install-ethernet-driver.ps1"
  Delete "$INSTDIR\ethernet-bridge-state.ps1"
  Delete "$INSTDIR\remove-ethernet-bridge.ps1"
  Delete "$INSTDIR\check-ethernet-field.ps1"
  Delete "$INSTDIR\register-room-link.ps1"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
SectionEnd
