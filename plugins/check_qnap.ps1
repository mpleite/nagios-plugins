<#
.SYNOPSIS
    check_qnap.ps1 - Plugin Nagios/NRDS para NAS QNAP via SNMPv2c, sem dependencias externas.

.DESCRIPTION
    Implementa um GET SNMPv2c nativo (UDP + codificacao BER) em PowerShell puro.
    Nao precisa de check_snmp.exe, DLLs nem modulos: um unico .ps1, distribuivel pelo NRDS.
    Compativel com Windows PowerShell 5.1 e PowerShell 7.

    Checks disponiveis (-Check):
      Disk   - Estado SMART do disco + temperatura (WARNING/CRITICAL por temperatura em C)
      Raid   - Estado do RAID/pool (Ready = OK; rebuild/sync = WARNING; resto = CRITICAL)
      Volume - Estado do volume (mesma logica do Raid)
      Free   - Espaco livre do volume em % (WARNING/CRITICAL quando abaixo dos limites)

.PARAMETER HostName
    IP ou nome do NAS (alias -H).
.PARAMETER Community
    Community SNMP v2c (alias -C). Por omissao: public.
.PARAMETER Check
    Disk | Raid | Volume | Free
.PARAMETER Index
    Indice do disco / RAID / volume (por omissao 1).
.PARAMETER Warning
    Disk: temperatura em C (omissao 45). Free: % livre minima (omissao 20).
.PARAMETER Critical
    Disk: temperatura em C (omissao 55). Free: % livre minima (omissao 10).

.EXAMPLE
    check_qnap.ps1 -H 192.168.10.120 -C public -Check Disk -Index 1
    check_qnap.ps1 -H 192.168.10.120 -C public -Check Raid
    check_qnap.ps1 -H 192.168.10.120 -C public -Check Volume
    check_qnap.ps1 -H 192.168.10.120 -C public -Check Free -Warning 20 -Critical 10

.NOTES
    by X10 - Timesten
    Exit codes: 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][Alias('H')][string]$HostName,
    [Alias('C')][string]$Community = 'public',
    [Parameter(Mandatory = $true)][ValidateSet('Disk', 'Raid', 'Volume', 'Free')][string]$Check,
    [int]$Index = 1,
    [double]$Warning = -1,
    [double]$Critical = -1,
    [int]$Port = 161,
    [int]$TimeoutMs = 2000,
    [int]$Retries = 2
)

$ErrorActionPreference = 'Stop'
$Inv = [Globalization.CultureInfo]::InvariantCulture
$ExitCodes = @{ OK = 0; WARNING = 1; CRITICAL = 2; UNKNOWN = 3 }

function Exit-Nagios([string]$State, [string]$Text, [string]$Perf) {
    $line = "$State - $Text"
    if ($Perf) { $line += " | $Perf" }
    Write-Output $line
    exit $ExitCodes[$State]
}

function Get-WorstState([string[]]$States) {
    foreach ($s in 'CRITICAL', 'WARNING', 'UNKNOWN') { if ($States -contains $s) { return $s } }
    return 'OK'
}

# ---------------------------------------------------------------- BER / SNMP

function New-Tlv([byte]$Tag, [byte[]]$Value) {
    $out = New-Object System.Collections.Generic.List[byte]
    $out.Add($Tag)
    $len = $Value.Length
    if ($len -lt 0x80) { $out.Add([byte]$len) }
    elseif ($len -lt 0x100) { $out.Add(0x81); $out.Add([byte]$len) }
    else { $out.Add(0x82); $out.Add([byte](($len -shr 8) -band 0xFF)); $out.Add([byte]($len -band 0xFF)) }
    if ($len -gt 0) { $out.AddRange($Value) }
    return , $out.ToArray()
}

function Join-Bytes {
    $l = New-Object System.Collections.Generic.List[byte]
    foreach ($a in $args) { $l.AddRange([byte[]]$a) }
    return , $l.ToArray()
}

function ConvertTo-BerInt([long]$n) {
    $b = New-Object System.Collections.Generic.List[byte]
    do {
        $b.Insert(0, [byte]($n -band 0xFF))
        $n = $n -shr 8
    } while (-not (($n -eq 0 -and ($b[0] -band 0x80) -eq 0) -or ($n -eq -1 -and ($b[0] -band 0x80) -ne 0)))
    return , (New-Tlv 0x02 $b.ToArray())
}

function ConvertTo-BerOid([string]$Oid) {
    $parts = @($Oid.Trim('.').Split('.') | ForEach-Object { [long]$_ })
    $b = New-Object System.Collections.Generic.List[byte]
    $b.Add([byte](40 * $parts[0] + $parts[1]))
    for ($i = 2; $i -lt $parts.Count; $i++) {
        $v = $parts[$i]
        $tmp = New-Object System.Collections.Generic.List[byte]
        $tmp.Insert(0, [byte]($v -band 0x7F))
        $v = $v -shr 7
        while ($v -gt 0) { $tmp.Insert(0, [byte](($v -band 0x7F) -bor 0x80)); $v = $v -shr 7 }
        $b.AddRange($tmp)
    }
    return , (New-Tlv 0x06 $b.ToArray())
}

function New-GetRequest([string]$Comm, [string[]]$Oids, [int]$ReqId) {
    $vbs = New-Object System.Collections.Generic.List[byte]
    foreach ($o in $Oids) {
        $vb = Join-Bytes (ConvertTo-BerOid $o) (New-Tlv 0x05 ([byte[]]@()))
        $vbs.AddRange([byte[]](New-Tlv 0x30 $vb))
    }
    $pdu = Join-Bytes (ConvertTo-BerInt $ReqId) (ConvertTo-BerInt 0) (ConvertTo-BerInt 0) (New-Tlv 0x30 $vbs.ToArray())
    $msg = Join-Bytes (ConvertTo-BerInt 1) (New-Tlv 0x04 ([Text.Encoding]::ASCII.GetBytes($Comm))) (New-Tlv 0xA0 $pdu)
    return , (New-Tlv 0x30 $msg)
}

function Read-Tlv([byte[]]$Buf, [int]$Pos) {
    $tag = $Buf[$Pos]; $Pos++
    $len = [int]$Buf[$Pos]; $Pos++
    if ($len -band 0x80) {
        $n = $len -band 0x7F; $len = 0
        for ($i = 0; $i -lt $n; $i++) { $len = ($len -shl 8) -bor $Buf[$Pos]; $Pos++ }
    }
    return @{ Tag = [int]$tag; Start = $Pos; Len = $len; Next = $Pos + $len }
}

function ConvertFrom-BerValue([byte[]]$Buf, $T) {
    $s = $T.Start; $e = $T.Next
    switch ($T.Tag) {
        0x02 {
            # INTEGER (com sinal)
            $v = [long]0
            if ($T.Len -gt 0 -and ($Buf[$s] -band 0x80)) { $v = [long]-1 }
            for ($i = $s; $i -lt $e; $i++) { $v = ($v -shl 8) -bor [long]$Buf[$i] }
            return $v
        }
        0x04 { return [Text.Encoding]::UTF8.GetString($Buf, $s, $T.Len) }   # OCTET STRING
        0x05 { return $null }                                                # NULL
        { $_ -in 0x41, 0x42, 0x43, 0x46 } {
            # Counter32 / Gauge32 / TimeTicks / Counter64 (sem sinal)
            $v = [decimal]0
            for ($i = $s; $i -lt $e; $i++) { $v = $v * 256 + $Buf[$i] }
            return $v
        }
        default { return ('<tipo 0x{0:X2} nao suportado>' -f $T.Tag) }
    }
}

function Get-Snmp([string[]]$Oids) {
    $reqId = Get-Random -Minimum 1 -Maximum 2147483647
    $packet = New-GetRequest $Community $Oids $reqId
    $resp = $null
    $udp = New-Object System.Net.Sockets.UdpClient
    try {
        $udp.Client.ReceiveTimeout = $TimeoutMs
        $udp.Connect($HostName, $Port)
        for ($try = 0; $try -le $Retries -and $null -eq $resp; $try++) {
            [void]$udp.Send($packet, $packet.Length)
            try {
                $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
                $resp = $udp.Receive([ref]$ep)
            } catch { $resp = $null }
        }
    } finally { $udp.Close() }

    if ($null -eq $resp) {
        throw "Sem resposta SNMP de ${HostName}:$Port (timeout, community errada ou ACL no NAS?)"
    }

    $msg = Read-Tlv $resp 0
    $ver = Read-Tlv $resp $msg.Start
    $com = Read-Tlv $resp $ver.Next
    $pdu = Read-Tlv $resp $com.Next
    if ($pdu.Tag -ne 0xA2) { throw ('Resposta SNMP inesperada (PDU 0x{0:X2})' -f $pdu.Tag) }
    $rid = Read-Tlv $resp $pdu.Start
    $est = Read-Tlv $resp $rid.Next
    $eix = Read-Tlv $resp $est.Next
    if ((ConvertFrom-BerValue $resp $rid) -ne $reqId) { throw 'Resposta SNMP com request-id diferente' }
    $errStatus = ConvertFrom-BerValue $resp $est
    if ($errStatus -ne 0) { throw "Erro SNMP: error-status $errStatus, error-index $(ConvertFrom-BerValue $resp $eix)" }

    $vbl = Read-Tlv $resp $eix.Next
    $result = @{}
    $pos = $vbl.Start; $i = 0
    while ($pos -lt $vbl.Next) {
        $vb = Read-Tlv $resp $pos
        $oidT = Read-Tlv $resp $vb.Start
        $valT = Read-Tlv $resp $oidT.Next
        if ($valT.Tag -in 0x80, 0x81, 0x82) {
            throw "OID $($Oids[$i]) nao existe neste equipamento (indice errado ou firmware sem este ramo da MIB)"
        }
        $result[$Oids[$i]] = ConvertFrom-BerValue $resp $valT
        $pos = $vb.Next; $i++
    }
    return $result
}

# ---------------------------------------------------------------- Auxiliares

function Get-ArrayState([string]$Status) {
    if ($Status -match '^\s*Ready\s*$') { return 'OK' }
    if ($Status -match 'rebuild|sync|migrat|expan|scrub|initial|check') { return 'WARNING' }
    return 'CRITICAL'
}

function Format-Size([decimal]$Bytes) {
    $units = 'B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'
    $v = [double]$Bytes; $i = 0
    while ($v -ge 1024 -and $i -lt $units.Count - 1) { $v /= 1024; $i++ }
    return ('{0:N2} {1}' -f $v, $units[$i])
}

function Num([double]$n) { return $n.ToString('0.##', $Inv) }

# ---------------------------------------------------------------- Checks

$Base = '1.3.6.1.4.1.24681'

try {
    switch ($Check) {

        'Disk' {
            if ($Warning -lt 0) { $Warning = 45 }
            if ($Critical -lt 0) { $Critical = 55 }
            $oSmart = "$Base.1.2.11.1.7.$Index"
            $oTemp = "$Base.1.2.11.1.3.$Index"
            $r = Get-Snmp @($oSmart, $oTemp)
            $smart = ([string]$r[$oSmart]).Trim()
            $tempStr = ([string]$r[$oTemp]).Trim()

            $states = @()
            if ($smart -match '^(GOOD|Normal)$') { $states += 'OK' }
            elseif ($smart -match '^Warning$') { $states += 'WARNING' }
            else { $states += 'CRITICAL' }

            $text = "Disco ${Index}: SMART $smart"
            $perf = ''
            if ($tempStr -match '(-?\d+)\s*C') {
                $temp = [int]$Matches[1]
                $text += ", $temp C"
                if ($temp -ge $Critical) { $states += 'CRITICAL' }
                elseif ($temp -ge $Warning) { $states += 'WARNING' }
                $perf = "'temp'=$temp;$(Num $Warning);$(Num $Critical);;"
            }
            Exit-Nagios (Get-WorstState $states) $text $perf
        }

        'Raid' {
            $oStatus = "$Base.1.4.1.1.1.2.1.2.1.5.$Index"
            $oLevel = "$Base.1.4.1.1.1.2.1.2.1.7.$Index"
            $r = Get-Snmp @($oStatus, $oLevel)
            $status = ([string]$r[$oStatus]).Trim()
            $level = ([string]$r[$oLevel]).Trim()
            Exit-Nagios (Get-ArrayState $status) "RAID $level (grupo $Index): $status" ''
        }

        'Volume' {
            $oName = "$Base.1.3.17.1.2.$Index"
            $oStatus = "$Base.1.3.17.1.6.$Index"
            $r = Get-Snmp @($oName, $oStatus)
            $name = ([string]$r[$oName]) -replace '^\[Volume\s*', '' -replace '\]\s*$', ''
            $status = ([string]$r[$oStatus]).Trim()
            Exit-Nagios (Get-ArrayState $status) "Volume ${name}: $status" ''
        }

        'Free' {
            if ($Warning -lt 0) { $Warning = 20 }
            if ($Critical -lt 0) { $Critical = 10 }
            if ($Critical -gt $Warning) { throw 'No check Free, -Critical tem de ser menor ou igual a -Warning (sao % livre minimas)' }
            $oName = "$Base.1.3.17.1.2.$Index"
            $oTotal = "$Base.1.3.17.1.4.$Index"
            $oFree = "$Base.1.3.17.1.5.$Index"
            $r = Get-Snmp @($oName, $oTotal, $oFree)
            $name = ([string]$r[$oName]) -replace '^\[Volume\s*', '' -replace '\]\s*$', ''
            # Valores do ramo .1.3.17 vem em KB
            $totalB = [decimal]$r[$oTotal] * 1024
            $freeB = [decimal]$r[$oFree] * 1024
            if ($totalB -le 0) { throw "Volume $name reporta tamanho total 0" }
            $pct = [double]($freeB / $totalB * 100)

            if ($pct -le $Critical) { $state = 'CRITICAL' }
            elseif ($pct -le $Warning) { $state = 'WARNING' }
            else { $state = 'OK' }

            $warnB = [math]::Floor([double]$totalB * $Warning / 100)
            $critB = [math]::Floor([double]$totalB * $Critical / 100)
            $text = "Volume ${name}: $(Format-Size $freeB) livres de $(Format-Size $totalB) ($($pct.ToString('0.00', $Inv))%)"
            $perf = "'free_pct'=$($pct.ToString('0.00', $Inv))%;$(Num $Warning):;$(Num $Critical):;0;100 " +
                    "'free'=$($freeB.ToString($Inv))B;$($warnB.ToString('0', $Inv)):;$($critB.ToString('0', $Inv)):;0;$($totalB.ToString($Inv))"
            Exit-Nagios $state $text $perf
        }
    }
}
catch {
    Exit-Nagios 'UNKNOWN' $_.Exception.Message ''
}
