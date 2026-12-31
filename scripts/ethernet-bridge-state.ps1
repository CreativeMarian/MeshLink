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
