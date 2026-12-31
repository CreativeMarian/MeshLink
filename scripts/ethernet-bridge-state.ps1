# Read-only modern Windows netsh bridge inventory. Require exact GUID rows.
# The displayed binding component is not a reliable membership indicator on
# all Windows versions. Unknown/localized flag values fail closed.
function Get-MeshLinkBridgePorts {
    $out=@(& netsh.exe bridge show adapter 2>&1)
    if($LASTEXITCODE -ne 0){throw 'netsh bridge show adapter is unsupported'}
    $yes=@('Yes','Ja','Oui','Sim','Tak','Ano','Evet',[string][char]0x662F,('S'+[char]0xED),('S'+[char]0xEC),([string][char]0x0414+[char]0x0430),([string][char]0x306F+[char]0x3044),[string][char]0xC608)
    $no=@('No','Nein','Non','Nie','Ne',[string][char]0x5426,('N'+[char]0xE3+'o'),([string][char]0x041D+[char]0x0435+[char]0x0442),([string][char]0x3044+[char]0x3044+[char]0x3048),([string][char]0xC544+[char]0xB2C8+[char]0xC694),('Hay'+[char]0x131+'r'))
    $rows=@(foreach($line in $out){
        if([string]$line -match '^\s*(\d+)\s+(\{[0-9a-fA-F-]{36}\})\s+(.+?)\s{2,}(\S+)\s+(\S+)\s+(.+?)\s*$'){
            $id=[int]$Matches[1];$guid=([Guid]$Matches[2]).ToString('D');$name=$Matches[3].Trim();$member=$Matches[4];$eligible=$Matches[5]
            if($member -notin ($yes+$no) -or $eligible -notin ($yes+$no)){throw "Unknown Windows bridge flags for $name"}
            [PSCustomObject]@{id=$id;guid=$guid;name=$name;member=($member -in $yes);eligible=($eligible -in $yes)}
        }elseif([string]$line -match '^\s*\d+\s+\{[0-9a-fA-F-]{36}\}'){
            throw "Could not read Windows bridge row: $line"
        }
    })
    if(-not $rows.Count -or @($rows.guid | Select-Object -Unique).Count -ne $rows.Count){throw 'Cannot determine unique bridge port identities'}
    $rows
}
function Get-MeshLinkBridgeGuids {
    $out=@(& netsh.exe bridge list 2>&1)
    if($LASTEXITCODE -ne 0){throw 'netsh bridge list is unsupported'}
    @([regex]::Matches(($out -join "`n"),'\{[0-9a-fA-F-]{36}\}') | ForEach-Object {([Guid]$_.Value).ToString('D')} | Select-Object -Unique)
}

# NDIS rebinds/disconnects the TAP device once a bridge is created/destroyed.
# Open just an explicitly selected, verified dedicated TAP while applying
# Windows IP policy. Closing the handle restores the previous idle media state.
function Open-MeshLinkTapMedia([string]$name,[Guid]$guid) {
    if($name -cnotin @('MeshLink Ethernet','MeshLink VM LAN')){throw 'Not a MeshLink dedicated TAP name'}
    $a=@(Get-NetAdapter -IncludeHidden | Where-Object Name -ceq $name)
    if($a.Count -ne 1 -or ([Guid]$a[0].InterfaceGuid) -ne $guid -or $a[0].InterfaceDescription -notlike '*TAP-Windows*'){throw 'Cannot identify dedicated TAP for media activation'}
    if(-not ('MeshLink.NativeTapMedia' -as [type])){
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
namespace MeshLink {
    public sealed class NativeTapMedia : IDisposable {
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        private static extern SafeFileHandle CreateFile(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
        [DllImport("kernel32.dll", SetLastError=true)]
        private static extern bool DeviceIoControl(SafeFileHandle h,uint code,ref uint input,uint inputLen,out uint output,uint outputLen,out uint returned,IntPtr overlapped);
        private SafeFileHandle handle;
        public NativeTapMedia(Guid guid) {
            handle=CreateFile(@"\\.\Global\"+guid.ToString("B")+".tap",0xc0000000,0,IntPtr.Zero,3,0,IntPtr.Zero);
            if(handle.IsInvalid){int err=Marshal.GetLastWin32Error();handle.Dispose();throw new Win32Exception(err);}
            try{Set(true);}catch{handle.Dispose();throw;}
        }
        private void Set(bool up) {
            uint state=up?1u:0u,output,bytes;
            if(!DeviceIoControl(handle,0x00220018,ref state,4,out output,4,out bytes,IntPtr.Zero))throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        public void Dispose(){
            if(handle==null||handle.IsClosed)return;
            try{Set(false);}catch(Win32Exception){}finally{handle.Dispose();}
        }
    }
}
'@
    }
    # Rebinding can briefly leave the new device path unavailable; never
    # retry a different device, or acquire an already active TAP.
    for($i=0;$i -lt 12;$i++){
        $current=@(Get-NetAdapter -IncludeHidden | Where-Object Name -ceq $name)
        if($current.Count -ne 1 -or ([Guid]$current[0].InterfaceGuid) -ne $guid -or $current[0].InterfaceDescription -notlike '*TAP-Windows*'){throw 'Dedicated TAP identity changed'}
        if($current[0].Status -eq 'Up'){return $null}
        try{return [MeshLink.NativeTapMedia]::new($guid)}catch{if($i -eq 11){throw};Start-Sleep -Milliseconds 500}
    }
}
