param([switch]$SelfTest)
$ErrorActionPreference='Stop'
function ConvertFrom-RdpiLink([string]$text) {
    $text=$text.Trim()
    if ($text.Length -gt 512) {throw 'Invalid R-DPI link'}
    $text=$text -creplace '^rdpi://v1/','rdpi://v2/udp/'
    if ($text -cnotmatch '^rdpi://(v2/(udp|tcp)|v3/(tls))/([0-9.]{7,15})/([1-9][0-9]{0,4})/([0-9.]{7,15})/(?:([a-z0-9.-]{4,253})/)?([A-Za-z0-9_-]{108})$') {throw 'Expected rdpi:// link v1, v2 or v3'}
    $mode=$Matches[1].Substring(3)
    $server=$Matches[4]
    $port=[int]$Matches[5]
    $client=$Matches[6]
    $mask=$Matches[7]
    $key=[Convert]::FromBase64String($Matches[8].Replace('-','+').Replace('_','/'))
    foreach($ip in @($server,$client)){
        if ($ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or ([ipaddress]$ip).ToString() -ne $ip) {throw 'Invalid IPv4'}
    }
    if ($client -notmatch '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)' -or $client -eq $server -or $server -match '^(0\.|127\.|169\.254\.)' -or ([ipaddress]$server).GetAddressBytes()[0] -gt 223 -or $port -gt 65535 -or $key[0] -ne 99 -or (($mode -eq 'tls') -ne [bool]$mask)) {throw 'Invalid R-DPI profile'}
    $bytes=([ipaddress]$client).GetAddressBytes()
    $v6='fd77:9::{0:x2}{1:x2}:{2:x2}{3:x2}' -f $bytes[0],$bytes[1],$bytes[2],$bytes[3]
    $flags=switch($mode){'tls' {" --tcp --tls $mask"} 'tcp' {' --tcp'} default {''}}
    [pscustomobject]@{Server=$server;Port=$port;Client=$client;IPv6=$v6;Flags=$flags;Key=$key}
}
if($SelfTest){
    $data=[byte[]](1..81)
    $data[0]=99
    $encoded=[Convert]::ToBase64String($data).Replace('+','-').Replace('/','_')
    foreach($v in 'v1','v2/tcp','v2/udp','v3/tls'){
        $extra=if($v -eq 'v3/tls'){'example.org/'}else{''}
        $p=ConvertFrom-RdpiLink "rdpi://$v/192.0.2.1/443/10.9.0.2/$extra$encoded"
        if ($p.IPv6 -ne 'fd77:9::0a09:0002' -or $p.Key.Length -ne 81 -or ($v -eq 'v3/tls' -and $p.Flags -ne ' --tcp --tls example.org')) {throw 'Parser error'}
    }
    Write-Host 'Profile tests passed'
    exit 0
}
if(-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run Connect.cmd as administrator'}
$prefixes=@('0.0.0.0/1','128.0.0.0/1','::/1','8000::/1')
if(Get-NetRoute -PolicyStore ActiveStore | Where-Object {$_.DestinationPrefix -in $prefixes}){throw 'Disconnect other VPNs before starting R-DPI'}
$secret=Read-Host 'Paste rdpi:// link' -AsSecureString
$ptr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
try {$p=ConvertFrom-RdpiLink ([Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr))}
finally {[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr); $secret.Dispose()}
$name='RDPI-'+[guid]::NewGuid().ToString('N').Substring(0,8)
$routes=@()
$proc=$null
try{
    $path=Find-NetRoute -RemoteIPAddress $p.Server | Where-Object {$_.DestinationPrefix} | Select-Object -First 1
    if(!$path){throw 'No route to server'}
    $start=New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName=Join-Path $PSScriptRoot 'proto.exe'
    $start.WorkingDirectory=$PSScriptRoot
    $start.UseShellExecute=$false
    $start.RedirectStandardInput=$true
    $start.RedirectStandardOutput=$true
    $start.EnvironmentVariables['RDPI_WATCH_STDIN']='1'
    $start.Arguments="c - $($p.Server):$($p.Port) $name $($p.Client)$($p.Flags)"
    $proc=[Diagnostics.Process]::Start($start)
    $proc.StandardInput.BaseStream.Write($p.Key,0,81)
    $proc.StandardInput.BaseStream.Flush()
    [Array]::Clear($p.Key,0,81)
    Write-Host 'Waiting for server...'
    $ready=$proc.StandardOutput.ReadLineAsync()
    if(!$ready.Wait(35000) -or $ready.Result -ne 'RDPI_READY' -or $proc.HasExited){throw 'No confirmed R-DPI session. Check server, link and clock.'}
    $adapter=Get-NetAdapter -Name $name
    $idx=$adapter.ifIndex
    if($path.DestinationPrefix -in '0.0.0.0/0','0.0.0.0/1','128.0.0.0/1'){
        $routes+=New-NetRoute -DestinationPrefix "$($p.Server)/32" -InterfaceIndex $path.InterfaceIndex -NextHop $path.NextHop -RouteMetric 1 -PolicyStore ActiveStore
    }
    foreach($family in 'IPv4','IPv6'){
        Set-NetIPInterface -InterfaceIndex $idx -AddressFamily $family -NlMtuBytes 1280 -InterfaceMetric 3 -DadTransmits 0 -PolicyStore ActiveStore
    }
    New-NetIPAddress -InterfaceIndex $idx -IPAddress $p.Client -PrefixLength 32 -PolicyStore ActiveStore | Out-Null
    New-NetIPAddress -InterfaceIndex $idx -IPAddress $p.IPv6 -PrefixLength 128 -PolicyStore ActiveStore | Out-Null
    Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses @('1.1.1.1','1.0.0.1')
    foreach($prefix in $prefixes){
        if($proc.HasExited){throw 'Client exited'}
        $hop=if($prefix.Contains(':')){'::'}else{'0.0.0.0'}
        $routes+=New-NetRoute -DestinationPrefix $prefix -InterfaceIndex $idx -NextHop $hop -RouteMetric 1 -PolicyStore ActiveStore
    }
    Write-Host 'R-DPI started. Press Enter to disconnect.'
    while(!$proc.WaitForExit(200)){
        if([Console]::KeyAvailable -and [Console]::ReadKey($true).Key -eq 'Enter'){break}
    }
    if($proc.HasExited){throw 'Client exited'}
}finally{
    [Array]::Clear($p.Key,0,81)
    [array]::Reverse($routes)
    foreach($route in $routes){$route | Remove-NetRoute -Confirm:$false -ErrorAction Continue}
    if($proc){
        if(!$proc.HasExited){
            $proc.StandardInput.Close()
            if(!$proc.WaitForExit(3500)){$proc.Kill()}
        }
        $proc.Dispose()
    }
}
