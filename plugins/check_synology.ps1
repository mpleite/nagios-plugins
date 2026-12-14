<#
.SYNOPSIS
    check_synology.ps1 - Plugin Nagios/NRDS para NAS Synology via SNMPv2c, sem dependencias externas.

.DESCRIPTION
    Implementa GET/GETNEXT SNMPv2c nativo (UDP + codificacao BER) em PowerShell puro.
    Nao precisa de check_snmp.exe, DLLs nem modulos: um unico .ps1, distribuivel pelo NRDS.
    Compativel com Windows PowerShell 5.1 e PowerShell 7.

    Discos, storage pools e volumes sao procurados pelo NOME (ex.: "Disk 1", "Volume 1"),
    porque a Synology nao garante que o indice SNMP corresponda ao numero do disco.

    Checks disponiveis (-Check):
      System - Estado geral, fonte de alimentacao, ventoinhas e temperatura do sistema
      Disk   - Estado, saude, temperatura, vida restante (SSD) e bad sectors de um disco
      Raid   - Estado de um storage pool ou volume (Normal = OK; manutencao = WARNING;
               Degrade/Crashed = CRITICAL)
      Free   - Espaco livre de um volume em % (WARNING/CRITICAL quando abaixo dos limites)
      Update - Atualizacao do DSM disponivel (WARNING)

.PARAMETER HostName
    IP ou nome do NAS (alias -H).
.PARAMETER Community
    Community SNMP v2c (alias -C). Por omissao: public.
.PARAMETER Check
    System | Disk | Raid | Free | Update
.PARAMETER Disk
    Numero do disco/baia para -Check Disk (procura "Disk N").
.PARAMETER Name
    Nome do storage pool ou volume, tal como aparece no DSM.
    Por omissao: "Storage Pool 1" (Raid) e "Volume 1" (Free).
.PARAMETER Warning
    System/Disk: temperatura em C (omissao 55/50). Free: % livre minima (omissao 20).
.PARAMETER Critical
    System/Disk: temperatura em C (omissao 65/60). Free: % livre minima (omissao 10).
.PARAMETER LifeWarning
    Disk: % de vida restante (SSD) para WARNING (omissao 20).
.PARAMETER LifeCritical
    Disk: % de vida restante (SSD) para CRITICAL (omissao 10).

.EXAMPLE
    check_synology.ps1 -H 192.168.10.130 -C public -Check System
    check_synology.ps1 -H 192.168.10.130 -C public -Check Disk -Disk 1
    check_synology.ps1 -H 192.168.10.130 -C public -Check Raid -Name "Storage Pool 1"
    check_synology.ps1 -H 192.168.10.130 -C public -Check Free -Name "Volume 1" -Warning 20 -Critical 10

.NOTES
    AUTHOR  : Miguel - Timesten / x10.pt
    LICENSE : (c) 2026 Timesten / x10.pt. All Rights Reserved.
              PROPRIETARY SOFTWARE - Uso exclusivo autorizado apenas para Timesten/x10.pt
    Exit codes: 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][Alias('H')][string]$HostName,
    [Alias('C')][string]$Community = 'public',
    [Parameter(Mandatory = $true)][ValidateSet('System', 'Disk', 'Raid', 'Free', 'Update')][string]$Check,
    [int]$Disk = 0,
    [string]$Name = '',
    [double]$Warning = -1,
    [double]$Critical = -1,
    [int]$LifeWarning = 20,
    [int]$LifeCritical = 10,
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

function ConvertFrom-BerOid([byte[]]$Buf, $T) {
    $first = [int]$Buf[$T.Start]
    $parts = New-Object System.Collections.Generic.List[string]
    $parts.Add([string][math]::Min(2, [math]::Floor($first / 40)))
    $parts.Add([string]($first - 40 * [math]::Min(2, [math]::Floor($first / 40))))
    $v = [long]0
    for ($i = $T.Start + 1; $i -lt $T.Next; $i++) {
        $v = ($v -shl 7) -bor ($Buf[$i] -band 0x7F)
        if (($Buf[$i] -band 0x80) -eq 0) { $parts.Add([string]$v); $v = 0 }
    }
    return ($parts -join '.')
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
            $v = [long]0
            if ($T.Len -gt 0 -and ($Buf[$s] -band 0x80)) { $v = [long]-1 }
            for ($i = $s; $i -lt $e; $i++) { $v = ($v -shl 8) -bor [long]$Buf[$i] }
            return $v
        }
        0x04 { return [Text.Encoding]::UTF8.GetString($Buf, $s, $T.Len) }
        0x05 { return $null }
        0x06 { return (ConvertFrom-BerOid $Buf $T) }
        { $_ -in 0x41, 0x42, 0x43, 0x46 } {
            $v = [decimal]0
            for ($i = $s; $i -lt $e; $i++) { $v = $v * 256 + $Buf[$i] }
            return $v
        }
        default { return ('<tipo 0x{0:X2} nao suportado>' -f $T.Tag) }
    }
}

# Envia um PDU (0xA0 = GET, 0xA1 = GETNEXT) e devolve a lista de varbinds:
# @{ Oid; Value; Missing } - Missing = noSuchObject/noSuchInstance/endOfMibView
function Invoke-Snmp([byte]$PduTag, [string[]]$Oids) {
    $reqId = Get-Random -Minimum 1 -Maximum 2147483647
    $vbs = New-Object System.Collections.Generic.List[byte]
    foreach ($o in $Oids) {
        $vb = Join-Bytes (ConvertTo-BerOid $o) (New-Tlv 0x05 ([byte[]]@()))
        $vbs.AddRange([byte[]](New-Tlv 0x30 $vb))
    }
    $pdu = Join-Bytes (ConvertTo-BerInt $reqId) (ConvertTo-BerInt 0) (ConvertTo-BerInt 0) (New-Tlv 0x30 $vbs.ToArray())
    $msg = Join-Bytes (ConvertTo-BerInt 1) (New-Tlv 0x04 ([Text.Encoding]::ASCII.GetBytes($Community))) (New-Tlv $PduTag $pdu)
    $packet = New-Tlv 0x30 $msg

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
        throw "Sem resposta SNMP de ${HostName}:$Port (timeout, SNMP desligado no DSM, community errada ou firewall?)"
    }

    $m = Read-Tlv $resp 0
    $ver = Read-Tlv $resp $m.Start
    $com = Read-Tlv $resp $ver.Next
    $p = Read-Tlv $resp $com.Next
    if ($p.Tag -ne 0xA2) { throw ('Resposta SNMP inesperada (PDU 0x{0:X2})' -f $p.Tag) }
    $rid = Read-Tlv $resp $p.Start
    $est = Read-Tlv $resp $rid.Next
    $eix = Read-Tlv $resp $est.Next
    if ((ConvertFrom-BerValue $resp $rid) -ne $reqId) { throw 'Resposta SNMP com request-id diferente' }
    $errStatus = ConvertFrom-BerValue $resp $est
    if ($errStatus -ne 0) { throw "Erro SNMP: error-status $errStatus, error-index $(ConvertFrom-BerValue $resp $eix)" }

    $vbl = Read-Tlv $resp $eix.Next
    $out = @()
    $pos = $vbl.Start
    while ($pos -lt $vbl.Next) {
        $vb = Read-Tlv $resp $pos
        $oidT = Read-Tlv $resp $vb.Start
        $valT = Read-Tlv $resp $oidT.Next
        $missing = $valT.Tag -in 0x80, 0x81, 0x82
        $val = $null
        if (-not $missing) { $val = ConvertFrom-BerValue $resp $valT }
        $out += @{ Oid = (ConvertFrom-BerOid $resp $oidT); Value = $val; Missing = $missing }
        $pos = $vb.Next
    }
    return , $out
}

# GET de varios OIDs; devolve hashtable OID -> valor ($null se o OID nao existir)
function Get-Snmp([string[]]$Oids) {
    $vbs = Invoke-Snmp 0xA0 $Oids
    $h = @{}
    for ($i = 0; $i -lt $Oids.Count; $i++) {
        if ($vbs[$i].Missing) { $h[$Oids[$i]] = $null } else { $h[$Oids[$i]] = $vbs[$i].Value }
    }
    return $h
}

# Walk de uma coluna; devolve lista de @{ Index; Value }
function Get-SnmpColumn([string]$Column) {
    $prefix = $Column.Trim('.') + '.'
    $cur = $Column.Trim('.')
    $rows = @()
    for ($n = 0; $n -lt 256; $n++) {
        $vb = (Invoke-Snmp 0xA1 @($cur))[0]
        if ($vb.Missing -or -not $vb.Oid.StartsWith($prefix)) { break }
        $rows += @{ Index = $vb.Oid.Substring($prefix.Length); Value = $vb.Value }
        $cur = $vb.Oid
    }
    return , $rows
}

# Procura o indice SNMP de uma linha pelo nome (ex.: "Disk 1", "Volume 1")
function Find-Index([string]$Column, [string]$Wanted, [string]$What) {
    $rows = Get-SnmpColumn $Column
    foreach ($r in $rows) {
        if (([string]$r.Value).Trim() -ieq $Wanted.Trim()) { return $r.Index }
    }
    $names = ($rows | ForEach-Object { '"' + ([string]$_.Value).Trim() + '"' }) -join ', '
    if (-not $names) { $names = '(nenhum - firmware sem este ramo da MIB?)' }
    throw "$What `"$Wanted`" nao encontrado. Disponiveis: $names"
}

function Require($Value, [string]$What) {
    if ($null -eq $Value) { throw "OID de $What nao existe neste equipamento (versao do DSM?)" }
    return $Value
}

# ---------------------------------------------------------------- Auxiliares

function Format-Size([decimal]$Bytes) {
    $units = 'B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'
    $v = [double]$Bytes; $i = 0
    while ($v -ge 1024 -and $i -lt $units.Count - 1) { $v /= 1024; $i++ }
    return ('{0:N2} {1}' -f $v, $units[$i])
}

function Num([double]$n) { return $n.ToString('0.##', $Inv) }

function Get-Label([string[]]$Labels, $Code) {
    $c = [int]$Code
    if ($c -ge 0 -and $c -lt $Labels.Count -and $Labels[$c]) { return $Labels[$c] }
    return "codigo $c"
}

# SYNOLOGY-RAID-MIB raidStatus
$RaidLabels = @('', 'Normal', 'Repairing', 'Migrating', 'Expanding', 'Deleting', 'Creating',
    'RaidSyncing', 'RaidParityChecking', 'RaidAssembling', 'Canceling', 'Degrade', 'Crashed',
    'DataScrubbing', 'RaidDeploying', 'RaidUnDeploying', 'RaidMountCache', 'RaidUnmountCache',
    'RaidExpandingUnfinishedSHR', 'RaidConvertSHRToPool', 'RaidMigrateSHR1ToSHR2', 'RaidUnknownStatus')
# SYNOLOGY-DISK-MIB diskStatus / diskHealthStatus
$DiskLabels   = @('', 'Normal', 'Initialized', 'NotInitialized', 'SystemPartitionFailed', 'Crashed')
$HealthLabels = @('', 'Normal', 'Warning', 'Critical', 'Failing')
$OkFail       = @('', 'Normal', 'Failed')

# ---------------------------------------------------------------- Checks

$Base = '1.3.6.1.4.1.6574'

try {
    switch ($Check) {

        'System' {
            if ($Warning -lt 0) { $Warning = 55 }
            if ($Critical -lt 0) { $Critical = 65 }
            $o = @{
                Status = "$Base.1.1.0"; Temp = "$Base.1.2.0"; Power = "$Base.1.3.0"
                SysFan = "$Base.1.4.1.0"; CpuFan = "$Base.1.4.2.0"
                Model = "$Base.1.5.1.0"; Version = "$Base.1.5.3.0"
            }
            $r = Get-Snmp @($o.Status, $o.Temp, $o.Power, $o.SysFan, $o.CpuFan, $o.Model, $o.Version)
            $states = @(); $parts = @(); $perf = ''

            foreach ($k in @(@('Status', 'sistema'), @('Power', 'fonte'), @('SysFan', 'ventoinha sistema'), @('CpuFan', 'ventoinha CPU'))) {
                $v = $r[$o[$k[0]]]
                if ($null -eq $v) { continue }
                $parts += "$($k[1]) $(Get-Label $OkFail $v)"
                if ([int]$v -ne 1) { $states += 'CRITICAL' }
            }
            $temp = $r[$o.Temp]
            if ($null -ne $temp) {
                $parts += "$temp C"
                if ($temp -ge $Critical) { $states += 'CRITICAL' } elseif ($temp -ge $Warning) { $states += 'WARNING' }
                $perf = "'temp'=$temp;$(Num $Warning);$(Num $Critical);;"
            }
            if ($parts.Count -eq 0) { throw 'O NAS nao expoe a SYNOLOGY-SYSTEM-MIB' }
            $head = (@($r[$o.Model], $r[$o.Version]) | Where-Object { $_ }) -join ' '
            Exit-Nagios (Get-WorstState $states) "${head}: $($parts -join ', ')" $perf
        }

        'Disk' {
            if ($Disk -le 0 -and -not $Name) { throw 'Indica o disco com -Disk N (ou -Name "Disk N")' }
            if ($Warning -lt 0) { $Warning = 50 }
            if ($Critical -lt 0) { $Critical = 60 }
            $dname = if ($Name) { $Name } else { "Disk $Disk" }
            $t = "$Base.2.1.1"
            $i = Find-Index "$t.2" $dname 'Disco'
            $o = @{
                Model = "$t.3.$i"; Status = "$t.5.$i"; Temp = "$t.6.$i"
                Bad = "$t.9.$i"; Life = "$t.11.$i"; Health = "$t.13.$i"
            }
            $r = Get-Snmp @($o.Model, $o.Status, $o.Temp, $o.Bad, $o.Life, $o.Health)
            $states = @(); $perf = @()

            $status = [int](Require $r[$o.Status] 'diskStatus')
            switch ($status) { 1 { $states += 'OK' } { $_ -in 2, 3 } { $states += 'WARNING' } default { $states += 'CRITICAL' } }
            $parts = @("estado $(Get-Label $DiskLabels $status)")

            if ($null -ne $r[$o.Health]) {
                $h = [int]$r[$o.Health]
                $parts += "saude $(Get-Label $HealthLabels $h)"
                switch ($h) { 1 { } 2 { $states += 'WARNING' } default { $states += 'CRITICAL' } }
            }
            if ($null -ne $r[$o.Temp]) {
                $temp = $r[$o.Temp]
                $parts += "$temp C"
                if ($temp -ge $Critical) { $states += 'CRITICAL' } elseif ($temp -ge $Warning) { $states += 'WARNING' }
                $perf += "'temp'=$temp;$(Num $Warning);$(Num $Critical);;"
            }
            # diskRemainLife: -1 / 0 = nao suportado (HDD); SSD reporta % de vida restante
            if ($null -ne $r[$o.Life] -and $r[$o.Life] -gt 0) {
                $life = $r[$o.Life]
                $parts += "vida restante $life%"
                if ($life -le $LifeCritical) { $states += 'CRITICAL' } elseif ($life -le $LifeWarning) { $states += 'WARNING' }
                $perf += "'life'=$life%;${LifeWarning}:;${LifeCritical}:;0;100"
            }
            # diskBadSector: -1 = nao suportado (SSD)
            if ($null -ne $r[$o.Bad] -and $r[$o.Bad] -ge 0) {
                $bad = $r[$o.Bad]
                if ($bad -gt 0) { $parts += "$bad bad sectors"; $states += 'WARNING' }
                $perf += "'bad_sectors'=$bad;1;;0;"
            }
            $model = ([string]$r[$o.Model]).Trim()
            Exit-Nagios (Get-WorstState $states) "$dname ($model): $($parts -join ', ')" ($perf -join ' ')
        }

        'Raid' {
            $rname = if ($Name) { $Name } else { 'Storage Pool 1' }
            $t = "$Base.3.1.1"
            $i = Find-Index "$t.2" $rname 'Storage pool/volume'
            $r = Get-Snmp @("$t.3.$i", "$t.6.$i")
            $status = [int](Require $r["$t.3.$i"] 'raidStatus')
            $label = Get-Label $RaidLabels $status
            switch ($status) {
                1 { $state = 'OK' }
                { $_ -in 11, 12, 21 } { $state = 'CRITICAL' }
                default { $state = 'WARNING' }   # reparacao, sync, scrubbing, expansao...
            }
            $text = "${rname}: $label"
            $perf = ''
            if ($null -ne $r["$t.6.$i"]) {
                $hs = $r["$t.6.$i"]
                $text += ", $hs hot spare"
                $perf = "'hotspare'=$hs;;;0;"
            }
            Exit-Nagios $state $text $perf
        }

        'Free' {
            if ($Warning -lt 0) { $Warning = 20 }
            if ($Critical -lt 0) { $Critical = 10 }
            if ($Critical -gt $Warning) { throw 'No check Free, -Critical tem de ser menor ou igual a -Warning (sao % livre minimas)' }
            $vname = if ($Name) { $Name } else { 'Volume 1' }
            $t = "$Base.3.1.1"
            $i = Find-Index "$t.2" $vname 'Volume'
            $r = Get-Snmp @("$t.4.$i", "$t.5.$i")
            # raidFreeSize / raidTotalSize em bytes (Counter64)
            $freeB = [decimal](Require $r["$t.4.$i"] 'raidFreeSize')
            $totalB = [decimal](Require $r["$t.5.$i"] 'raidTotalSize')
            if ($totalB -le 0) { throw "$vname reporta tamanho total 0" }
            $pct = [double]($freeB / $totalB * 100)

            if ($pct -le $Critical) { $state = 'CRITICAL' }
            elseif ($pct -le $Warning) { $state = 'WARNING' }
            else { $state = 'OK' }

            $warnB = [math]::Floor([double]$totalB * $Warning / 100)
            $critB = [math]::Floor([double]$totalB * $Critical / 100)
            $text = "${vname}: $(Format-Size $freeB) livres de $(Format-Size $totalB) ($($pct.ToString('0.00', $Inv))%)"
            $perf = "'free_pct'=$($pct.ToString('0.00', $Inv))%;$(Num $Warning):;$(Num $Critical):;0;100 " +
                    "'free'=$($freeB.ToString($Inv))B;$($warnB.ToString('0', $Inv)):;$($critB.ToString('0', $Inv)):;0;$($totalB.ToString($Inv))"
            Exit-Nagios $state $text $perf
        }

        'Update' {
            $r = Get-Snmp @("$Base.1.5.3.0", "$Base.1.5.4.0")
            $ver = $r["$Base.1.5.3.0"]
            $u = [int](Require $r["$Base.1.5.4.0"] 'upgradeAvailable')
            switch ($u) {
                1 { Exit-Nagios 'WARNING' "$ver - atualizacao do DSM disponivel" '' }
                2 { Exit-Nagios 'OK' "$ver - sem atualizacoes pendentes" '' }
                default { Exit-Nagios 'OK' "$ver - nao foi possivel verificar atualizacoes (NAS sem acesso ao servidor da Synology?)" '' }
            }
        }
    }
}
catch {
    Exit-Nagios 'UNKNOWN' $_.Exception.Message ''
}
