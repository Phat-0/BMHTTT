param([string]$OutputDir='data/raw/variot',[int]$MaxRequests=90)
$ErrorActionPreference='Stop'
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$state=Join-Path $OutputDir 'checkpoint.json'
$url='https://www.variotdbs.pl/api/vulns/?jsonld=false'
$page=0
$headers=@{}
if($env:VARIOT_API_TOKEN){$headers.Authorization="Token $env:VARIOT_API_TOKEN"}
$requests=0
$stopReason=''
while($url -and $requests -lt $MaxRequests){
    $u=[uri]$url
    if($u.Host -ne 'www.variotdbs.pl' -or $u.Scheme -ne 'https' -or $u.Port -ne 443 -or $u.AbsolutePath -ne '/api/vulns/' -or $u.UserInfo){throw 'Unexpected pagination URL'}
    $dest=Join-Path $OutputDir ('page_{0:D6}.json' -f ($page+1))
    $cached=Test-Path -LiteralPath $dest
    if($cached){$text=Get-Content -LiteralPath $dest -Raw -Encoding utf8}
    else{
        $requests++
        try{$text=(Invoke-WebRequest -Uri $url -Headers $headers -TimeoutSec 90 -MaximumRedirection 0).Content}
        catch{$stopReason='Request stopped '+$_.Exception.Message;break}
    }
    $r=$text|ConvertFrom-Json -AsHashtable -DateKind String -Depth 100
    if($null -eq $r.results -or $null -eq $r['count']){throw 'Unexpected API response'}
    if(!$cached){[IO.File]::WriteAllText((Join-Path $PWD $dest),[string]$text)}
    $page++
    $url=$r.next
    @{next=$url;page=$page;count=$r['count']}|ConvertTo-Json|Set-Content -Encoding utf8 -LiteralPath $state
    if(!$cached){Start-Sleep -Seconds 1}
}
$vendors='hikvision|dahua|tp[ -]?link|axis|uniview|bosch|hanwha|d[ -]?link|mobotix'
$camera='\b(?:cameras?|cctv|ipcam|onvif|webcams?|video surveillance|network video recorder|video doorbell|video intercom)\b'
$writer=[IO.StreamWriter]::new((Join-Path $PWD "$OutputDir/camera_candidates.jsonl"),$false,[Text.UTF8Encoding]::new($false))
$n=0
try{
    for($j=1;$j -le $page;$j++){
        $file=Join-Path $OutputDir ('page_{0:D6}.json' -f $j)
        $p=Get-Content -LiteralPath $file -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable -DateKind String -Depth 100
        foreach($v in $p.results){
            $line=ConvertTo-Json -InputObject $v -Depth 100 -Compress
            if($line -match $camera){$writer.WriteLine($line);$n++}
        }
    }
}finally{$writer.Dispose()}
"Pages $page, requests $requests, candidates $n, incomplete $([bool]$url) $stopReason"
