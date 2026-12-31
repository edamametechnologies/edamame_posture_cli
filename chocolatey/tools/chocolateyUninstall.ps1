$packageName = 'edamame-posture'
$toolsDir = "$(Split-Path -parent $MyInvocation.MyCommand.Definition)"
$fileFullPath = Join-Path $toolsDir "edamame_posture.exe"

# Remove the service installed by `edamame_posture install-service`, if any
# (the configuration in %ProgramData%\EDAMAME\Posture is kept).
if ((Test-Path $fileFullPath) -and (Get-Service -Name 'edamame_posture' -ErrorAction SilentlyContinue)) {
    & $fileFullPath uninstall-service
}

# An AI agent the agent kill switch quarantined runs again: a daemon started
# without the service (`edamame_posture start`) may have quarantined it.
if (Test-Path $fileFullPath) {
    & $fileFullPath agent-quarantine-release-all
}

# Remove the binary file if it exists
if (Test-Path $fileFullPath) {
    Remove-Item $fileFullPath -Force -ErrorAction SilentlyContinue
}

# Remove shim registration
Uninstall-BinFile -Name $packageName -Path $fileFullPath



