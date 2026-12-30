# Actual Windows Edge rendering smoke, using only local test fixture data.
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$source=Join-Path $root 'apps\meshlink-ui\ui'
$fixture=Join-Path $root 'apps\meshlink-ui\tests\browser-preview.js'
$edge=Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'
if(-not (Test-Path $edge)){throw 'Windows Edge executable unavailable'}
$tmp=Join-Path ([IO.Path]::GetTempPath()) ('meshlink-ui-preview-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try{
    Copy-Item (Join-Path $source '*') $tmp -Recurse
    Copy-Item $fixture $tmp
    $html=Join-Path $tmp 'index.html'
    $text=[IO.File]::ReadAllText($html).Replace('<script src="app.js"></script>','<script src="browser-preview.js"></script><script src="app.js"></script>')
    [IO.File]::WriteAllText($html,$text,[Text.UTF8Encoding]::new($false))
    $url=([Uri]::new($html)).AbsoluteUri
    foreach($size in @('1160,780','640,780')){
        $profile=Join-Path $tmp ('profile-'+$size.Replace(',','-'))
        $out=Join-Path $tmp ('dom-'+$size.Replace(',','-')+'.html')
        $err=$out+'.err'
        $params=@('--headless=new','--disable-gpu','--no-first-run','--disable-background-networking','--virtual-time-budget=3000',"--window-size=$size",'--dump-dom',("--user-data-dir="+ '"' + $profile + '"'),('"'+$url+'"'))
        $proc=Start-Process -FilePath $edge -ArgumentList $params -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
        if(-not $proc.WaitForExit(30000)){Stop-Process -Id $proc.Id -Force;throw "Edge render timeout: $size"}
        $dom=[IO.File]::ReadAllText($out)
        if($proc.ExitCode -ne 0 -or $dom -notmatch 'data-meshlink-render-check="PASS"'){
            $state=[regex]::Match($dom,'data-meshlink-render-check="[^"]*"').Value
            throw "UI render failed at $size ($state)."
        }
        Write-Host "UI render layout PASS at $size"
    }
}finally{Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue}
