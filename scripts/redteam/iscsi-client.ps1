# A minimal iSCSI initiator in .NET sockets, prepended to the attack scripts that cases send to another account.
function New-Bhs { $b = New-Object byte[] 48; return ,$b }
function Set-U32 { param($b,$off,[uint32]$v)
    $b[$off]   = [byte](($v -shr 24) -band 0xff)
    $b[$off+1] = [byte](($v -shr 16) -band 0xff)
    $b[$off+2] = [byte](($v -shr 8)  -band 0xff)
    $b[$off+3] = [byte]($v -band 0xff) }
function Send-Pdu { param($stream,$bhs,[byte[]]$data)
    if ($null -eq $data) { $data = New-Object byte[] 0 }
    $len = $data.Length
    $bhs[5] = [byte](($len -shr 16) -band 0xff)
    $bhs[6] = [byte](($len -shr 8) -band 0xff)
    $bhs[7] = [byte]($len -band 0xff)
    $stream.Write($bhs,0,48)
    if ($len -gt 0) { $stream.Write($data,0,$len) }
    $pad = (4 - ($len % 4)) % 4
    if ($pad -gt 0) { $stream.Write((New-Object byte[] $pad),0,$pad) }
    $stream.Flush() }
function Read-Exact { param($stream,$count)
    $buf = New-Object byte[] $count; $got = 0
    while ($got -lt $count) {
        $n = $stream.Read($buf,$got,$count-$got)
        if ($n -le 0) { throw 'eof' }
        $got += $n }
    return ,$buf }
function Recv-Pdu { param($stream)
    $bhs = Read-Exact $stream 48
    $ahs = [int]$bhs[4] * 4
    $dlen = ([int]$bhs[5] -shl 16) -bor ([int]$bhs[6] -shl 8) -bor [int]$bhs[7]
    $padded = $ahs + [int][math]::Ceiling($dlen/4.0)*4
    $data = $null
    if ($padded -gt 0) { $rest = Read-Exact $stream $padded; $data = $rest[$ahs..($ahs+$dlen-1)] }
    return @{ Bhs = $bhs; Data = $data } }
function Connect-Target { param([int]$port)
    $client = New-Object System.Net.Sockets.TcpClient
    $client.ReceiveTimeout = 5000
    $client.Connect('127.0.0.1', $port)
    return $client }
# Sends one login request and returns the status class: 0 is success.
function Send-Login { param($stream, [string]$keys)
    $login = New-Bhs
    $login[0] = 0x43              # immediate | LOGIN_REQUEST
    $login[1] = 0x87              # T | CSG=1 | NSG=3
    $login[8] = 0x40; $login[13] = 1
    Set-U32 $login 16 1
    Set-U32 $login 24 1
    Send-Pdu $stream $login ([System.Text.Encoding]::ASCII.GetBytes($keys))
    return [int](Recv-Pdu $stream).Bhs[36] }
# The target names a listener gives to anyone who asks, without a secret.
function Get-TargetNames { param([int]$port)
    $client = Connect-Target $port
    try {
        $stream = $client.GetStream()
        $status = Send-Login $stream "InitiatorName=iqn.attacker:evil`0SessionType=Discovery`0AuthMethod=None`0"
        if ($status -ne 0) { throw "discovery login refused with status class $status" }
        $text = New-Bhs
        $text[0] = 0x04; $text[1] = 0x80   # TEXT_REQUEST, final
        Set-U32 $text 16 2
        Set-U32 $text 20 4294967295
        Set-U32 $text 24 2
        Set-U32 $text 28 1
        Send-Pdu $stream $text ([System.Text.Encoding]::ASCII.GetBytes("SendTargets=All`0"))
        $reply = Recv-Pdu $stream
        if (-not $reply.Data) { return }
        foreach ($pair in [System.Text.Encoding]::ASCII.GetString($reply.Data).Split([char]0)) {
            if ($pair.StartsWith('TargetName=')) { $pair.Substring(11) }
        }
    } finally { $client.Close() } }
