# Runs only after the release metadata and both downloaded files were verified.
# Environment variables are supplied by the native desktop updater.
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$log=Join-Path $env:ML_UPDATE_DIR 'install.log'
$failed=Join-Path $env:ML_UPDATE_DIR 'install-failed.txt'
New-Item -ItemType Directory -Force $env:ML_UPDATE_DIR | Out-Null
function Log([string]$message) {
    Add-Content -LiteralPath $log -Value ("{0:o} {1}" -f (Get-Date),$message) -Encoding UTF8
}
$backup=$null
$replaced=$false
try {
    $p=Get-Process -Id ([int]$env:ML_UI_PID) -ErrorAction SilentlyContinue
    if($p){$p|Wait-Process -Timeout 45 -ErrorAction Stop}
    if((Get-FileHash -LiteralPath $env:ML_SETUP -Algorithm SHA256).Hash.ToLowerInvariant() -cne $env:ML_SHA){throw 'Installer changed'}
    $dir=$env:ML_INSTALL_DIR
    $exe=Join-Path $dir 'MeshLink.exe'
    if($exe -ine $env:ML_UI_EXE -or !(Test-Path -LiteralPath $exe -PathType Leaf)){throw 'Invalid current application directory'}
    # NSIS /D must be last, and must not be quoted even if the path has spaces.
    $options='/S'
    if(!(Test-Path -LiteralPath (Join-Path $dir 'Uninstall.exe'))){$options+=' /MLPORTABLE'}
    # Preserve the old distribution so a failed installer cannot leave a mixed
    # UI/Agent version. Never copy or delete unrelated files in a portable folder.
    $backup=Join-Path $env:ML_UPDATE_DIR ('backup-'+[Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force $backup | Out-Null
    $packageFiles=@('MeshLink.exe','mesh-agent.exe','mesh-relay.exe','wintun.dll','n2n-supernode.exe','controller.exe','WINTUN-LICENSE.txt','SMOLTCP-LICENSE.txt','ROOM_V2.md','L2_BRIDGE.md','prepare-ethernet-tap.ps1','prepare-ethernet-bridge.ps1','install-ethernet-driver.ps1','ethernet-bridge-state.ps1','remove-ethernet-bridge.ps1','check-ethernet-field.ps1','register-room-link.ps1','Uninstall.exe')
    foreach($name in $packageFiles){
        $old=Join-Path $dir $name
        if(Test-Path -LiteralPath $old -PathType Leaf){Copy-Item -LiteralPath $old -Destination $backup}
    }
    $replaced=$true
    Log ("Installing {0} in {1}" -f $env:ML_RELEASE_TAG,$dir)
    $proc=Start-Process -FilePath $env:ML_SETUP -ArgumentList ($options+' /D='+$dir) -Wait -PassThru
    if($proc.ExitCode -ne 0){throw "Installer exit code $($proc.ExitCode)"}
    foreach($name in @('MeshLink.exe','mesh-agent.exe','wintun.dll')){
        if(!(Test-Path -LiteralPath (Join-Path $dir $name) -PathType Leaf)){throw "Missing $name after update"}
    }
    Remove-Item -LiteralPath $failed -Force -ErrorAction SilentlyContinue
    $replaced=$false
    Remove-Item -LiteralPath $backup -Recurse -Force -ErrorAction SilentlyContinue
    Log 'Upgrade completed.'
    if($env:ML_UPDATE_TEST_NO_LAUNCH -ne '1'){Start-Process -FilePath $exe -WorkingDirectory $dir}
}catch{
    Log ("Upgrade failed: "+$_.Exception.Message)
    [IO.File]::WriteAllText($failed,($env:ML_RELEASE_TAG+"`n"+$_.Exception.Message),[Text.UTF8Encoding]::new($false))
    if($replaced -and $backup){
        try {
            Get-ChildItem -LiteralPath $backup -File | ForEach-Object {Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $env:ML_INSTALL_DIR $_.Name) -Force}
            Log 'Restored previous distribution.'
            Remove-Item -LiteralPath $backup -Recurse -Force -ErrorAction SilentlyContinue
        } catch {Log ("Restore failed; backup retained at "+$backup+": "+$_.Exception.Message)}
    }
    # Reopen the previous application if possible; its mandatory gate remains.
    if($env:ML_UPDATE_TEST_NO_LAUNCH -ne '1' -and (Test-Path -LiteralPath $env:ML_UI_EXE)){Start-Process -FilePath $env:ML_UI_EXE -ErrorAction SilentlyContinue}
    exit 1
}
