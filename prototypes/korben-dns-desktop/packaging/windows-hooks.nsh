; Silent mode only: close the interface before the running-application
; check, so that the check finds nothing. Tauri's check shuts the interface
; down through the Restart Manager, which closed it but still reported a
; failure (Windows 11 ARM64) and cannot reach a window of another session
; (x64, installer started from a service session): in both cases the silent
; installation aborted at that check. A WM_CLOSE first, then a forced stop
; after 15 s. The interactive dialog of the check is left as it is.
!macro KORBEN_CLOSE_INTERFACE_SILENT
  ${If} ${Silent}
    nsExec::ExecToStack `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "if (Get-Process -Name '${MAINBINARYNAME}' -ErrorAction SilentlyContinue) { exit 0 }; exit 1"`
    Pop $0
    Pop $1
    ${If} $0 == 0
      nsExec::ExecToStack '"$SYSDIR\taskkill.exe" /IM "${MAINBINARYNAME}.exe"'
      Pop $0
      Pop $1
      StrCpy $2 0
      ${Do}
        Sleep 1000
        nsExec::ExecToStack `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "if (Get-Process -Name '${MAINBINARYNAME}' -ErrorAction SilentlyContinue) { exit 0 }; exit 1"`
        Pop $0
        Pop $1
        ${If} $0 != 0
          ${ExitDo}
        ${EndIf}
        IntOp $2 $2 + 1
        ${If} $2 >= 15
          nsExec::ExecToStack '"$SYSDIR\taskkill.exe" /F /IM "${MAINBINARYNAME}.exe"'
          Pop $0
          Pop $1
          Sleep 1000
          ${ExitDo}
        ${EndIf}
      ${Loop}
    ${EndIf}
  ${EndIf}
!macroend
Var KorbenUpgradeMode
!macro NSIS_HOOK_PREINSTALL
  StrCpy $KorbenUpgradeMode ""
  nsExec::ExecToStack `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "try { $$ErrorActionPreference = 'Stop'; $$dir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'KorbenDNS'; if (!(Test-Path -LiteralPath (Join-Path $$dir 'installation.json'))) { exit 0 }; $$file = Get-Item -LiteralPath (Join-Path $$dir 'preferences.json'); if ($$file.Length -gt 65536 -or ($$file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { exit 1 }; $$enabled = ([IO.File]::ReadAllText($$file.FullName) | ConvertFrom-Json).enabled; if ($$enabled -isnot [bool]) { exit 1 }; if ($$enabled) { exit 10 }; exit 11 } catch { exit 1 }"`
  Pop $0
  Pop $1
  ${If} $0 == 10
    StrCpy $KorbenUpgradeMode "--enabled true"
  ${ElseIf} $0 == 11
    StrCpy $KorbenUpgradeMode "--enabled false"
  ${ElseIf} $0 != 0
    Abort "KORBEN DNS could not read the previous DNS state. Repair the service before upgrading."
  ${EndIf}
  ; Tauri's installer runs this hook before its own running-application
  ; check, whose refusal (a user cancelling, or a shutdown the Restart
  ; Manager cannot perform) aborts the installation. The same check must
  ; therefore come first here: nothing below stops the service or removes
  ; the engine while an abort can still leave the previous installation in
  ; place (D20, measured as an upgrade that ended with the service registered
  ; and its binary deleted).
  !insertmacro KORBEN_CLOSE_INTERFACE_SILENT
  !insertmacro CheckIfAppIsRunning "$INSTDIR\${MAINBINARYNAME}.exe" "${PRODUCTNAME}"
  nsExec::ExecToStack `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "try { $$s = Get-Service -Name 'KorbenDNS' -ErrorAction SilentlyContinue; if ($$s) { Stop-Service -Name 'KorbenDNS' -ErrorAction Stop; $$s.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(120)) }; exit 0 } catch { exit 1 }"`
  Pop $0
  Pop $1
  ${If} $0 != 0
    Abort "KORBEN DNS could not stop its existing service."
  ${EndIf}
  ; Runtime files only. Preferences, root cache and certificates are stored
  ; separately under ProgramData and survive this verified-payload replacement.
  RMDir /r "$INSTDIR\engine"
!macroend
!macro NSIS_HOOK_POSTINSTALL
  nsExec::ExecToStack '"$INSTDIR\engine\bin\dns-personnel.exe" upgrade-service $KorbenUpgradeMode'
  Pop $0
  Pop $1
  ${If} $0 != 0
    Abort "KORBEN DNS could not update its DNS service. Open the application to repair it."
  ${EndIf}
!macroend
!macro NSIS_HOOK_PREUNINSTALL
  ; Same order as the installation: the uninstaller's own check comes after
  ; this hook, and the service must not be removed before an abort is
  ; still harmless (D20).
  !insertmacro KORBEN_CLOSE_INTERFACE_SILENT
  !insertmacro CheckIfAppIsRunning "$INSTDIR\${MAINBINARYNAME}.exe" "${PRODUCTNAME}"
  ${If} ${FileExists} "$INSTDIR\engine\bin\dns-personnel.exe"
    nsExec::ExecToStack '"$INSTDIR\engine\bin\dns-personnel.exe" remove-package'
    Pop $0
    Pop $1
    ${If} $0 != 0
      SetErrorLevel 1
      Abort "KORBEN DNS could not restore network DNS settings. Repair the service before uninstalling."
    ${EndIf}
    Sleep 2000
  ${Else}
    Abort "KORBEN DNS engine missing. Repair the installation before uninstalling."
  ${EndIf}
!macroend
