#!/usr/bin/env bash
#
# check_synology.sh - Plugin Nagios para NAS Synology via SNMPv2c
#
# Requer apenas net-snmp (Debian/Ubuntu: apt install snmp). Bash 4+, awk.
# Mesmos checks e output que o check_synology.ps1 (versao Windows/NRDS).
#
# Discos, storage pools e volumes sao procurados pelo NOME ("Disk 1", "Volume 1"),
# porque a Synology nao garante que o indice SNMP corresponda ao numero do disco.
#
# Uso:
#   check_synology.sh -H <host> [-C community] -k <check> [opcoes]
#
#   -H, --host           IP ou nome do NAS
#   -C, --community      Community SNMP v2c (omissao: public)
#   -k, --check          System | Disk | Raid | Free | Update
#   -d, --disk N         Numero do disco para -k Disk (procura "Disk N")
#   -n, --name NOME      Nome do storage pool/volume (omissao: "Storage Pool 1" no Raid,
#                        "Volume 1" no Free) ou do disco
#   -w, --warning N      System/Disk: temperatura C (55/50) | Free: % livre minima (20)
#   -c, --critical N     System/Disk: temperatura C (65/60) | Free: % livre minima (10)
#       --life-warning N Disk: % vida restante SSD para WARNING (20)
#       --life-critical N Disk: % vida restante SSD para CRITICAL (10)
#   -p, --port N         Porta SNMP (161)
#   -t, --timeout N      Timeout em segundos por tentativa (2)
#
# Exemplos:
#   check_synology.sh -H 192.168.10.130 -k System
#   check_synology.sh -H 192.168.10.130 -k Disk -d 1
#   check_synology.sh -H 192.168.10.130 -k Raid -n "Storage Pool 1"
#   check_synology.sh -H 192.168.10.130 -k Free -n "Volume 1" -w 20 -c 10
#
# AUTHOR  : Miguel - Timesten / x10.pt
# LICENSE : (c) 2026 Timesten / x10.pt. All Rights Reserved.
#           PROPRIETARY SOFTWARE - Uso exclusivo autorizado apenas para Timesten/x10.pt
#
# Exit codes: 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN

HOST=""; COMM="public"; CHECK=""; DISK=0; NAME=""
WARN=""; CRIT=""; LIFE_WARN=20; LIFE_CRIT=10; PORT=161; TIMEOUT=2; RETRIES=2
BASE=".1.3.6.1.4.1.6574"

STATE=0
declare -a PARTS=()
declare -a PERF=()

nagios_exit() {   # nagios_exit <code> <texto> [perf]
    local names=(OK WARNING CRITICAL UNKNOWN)
    local line="${names[$1]} - $2"
    [[ -n "$3" ]] && line+=" | $3"
    echo "$line"
    exit "$1"
}
unknown() { nagios_exit 3 "$1"; }

raise() {         # raise <0|1|2> - guarda o pior estado
    (( $1 > STATE )) && STATE=$1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -H|--host)        HOST="$2"; shift 2 ;;
        -C|--community)   COMM="$2"; shift 2 ;;
        -k|--check)       CHECK="$2"; shift 2 ;;
        -d|--disk)        DISK="$2"; shift 2 ;;
        -n|--name)        NAME="$2"; shift 2 ;;
        -w|--warning)     WARN="$2"; shift 2 ;;
        -c|--critical)    CRIT="$2"; shift 2 ;;
        --life-warning)   LIFE_WARN="$2"; shift 2 ;;
        --life-critical)  LIFE_CRIT="$2"; shift 2 ;;
        -p|--port)        PORT="$2"; shift 2 ;;
        -t|--timeout)     TIMEOUT="$2"; shift 2 ;;
        -h|--help)        sed -n '2,38p' "$0" | sed 's/^# \{0,1\}//'; exit 3 ;;
        *)                unknown "Argumento desconhecido: $1" ;;
    esac
done

[[ -z "$HOST" ]] && unknown "Falta -H <host>"
command -v snmpget >/dev/null 2>&1 || unknown "snmpget nao encontrado (apt install snmp)"
CHECK="${CHECK,,}"

SNMP_OPTS=(-v2c -c "$COMM" -t "$TIMEOUT" -r "$RETRIES" -On -Oe -Ot -Lo)
export MIBS=""   # nao carregar MIBs (mais rapido e sem avisos)

# GET de varios OIDs; preenche o array global VAL com os valores pela mesma ordem
# (string vazia se o OID nao existir)
snmp_get() {
    local out line oid val
    out=$(snmpget "${SNMP_OPTS[@]}" "$HOST:$PORT" "$@" 2>&1)
    if [[ $? -ne 0 && "$out" != *"No Such"* ]]; then
        [[ "$out" == *Timeout* ]] && unknown "Sem resposta SNMP de $HOST:$PORT (timeout, SNMP desligado no DSM, community errada ou firewall?)"
        unknown "Erro SNMP: $(echo "$out" | head -1)"
    fi
    VAL=()
    declare -A got=()
    while IFS= read -r line; do
        [[ "$line" == .* ]] || continue
        oid="${line%% = *}"
        val="${line#* = }"
        if [[ "$val" == *"No Such"* ]]; then val=""
        else
            val="${val#*: }"          # remove "INTEGER: ", "STRING: ", "Counter64: "
            val="${val#\"}"; val="${val%\"}"
        fi
        got["$oid"]="$val"
    done <<< "$out"
    for oid in "$@"; do VAL+=("${got[$oid]}"); done
}

# Procura o indice SNMP de uma linha pelo nome; resultado em IDX
find_index() {   # find_index <coluna> <nome> <descricao>
    local col="$1" wanted="$2" what="$3" out line oid val names=""
    out=$(snmpwalk "${SNMP_OPTS[@]}" "$HOST:$PORT" "$col" 2>&1)
    [[ "$out" == *Timeout* ]] && unknown "Sem resposta SNMP de $HOST:$PORT (timeout, SNMP desligado no DSM, community errada ou firewall?)"
    IDX=""
    while IFS= read -r line; do
        [[ "$line" == "$col".* ]] || continue
        oid="${line%% = *}"
        val="${line#* = }"; val="${val#*: }"; val="${val#\"}"; val="${val%\"}"
        names+="\"$val\", "
        if [[ "${val,,}" == "${wanted,,}" ]]; then IDX="${oid##*.}"; return 0; fi
    done <<< "$out"
    [[ -z "$names" ]] && names="(nenhum - firmware sem este ramo da MIB?)  "
    unknown "$what \"$wanted\" nao encontrado. Disponiveis: ${names%, }"
}

fmt_size() {      # bytes -> TiB/GiB legivel
    awk -v b="$1" 'BEGIN { split("B KiB MiB GiB TiB PiB", u, " "); i=1;
        while (b >= 1024 && i < 6) { b /= 1024; i++ } printf "%.2f %s", b, u[i] }'
}
ge() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a >= b) }'; }
le() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a <= b) }'; }
is_int() { [[ "$1" =~ ^-?[0-9]+$ ]]; }

label() {         # label <tabela> <codigo>
    local -n tbl="$1"
    local c="$2"
    if is_int "$c" && (( c >= 0 && c < ${#tbl[@]} )) && [[ -n "${tbl[$c]}" ]]; then echo "${tbl[$c]}"; else echo "codigo $c"; fi
}

RAID_LABELS=("" Normal Repairing Migrating Expanding Deleting Creating RaidSyncing RaidParityChecking
    RaidAssembling Canceling Degrade Crashed DataScrubbing RaidDeploying RaidUnDeploying RaidMountCache
    RaidUnmountCache RaidExpandingUnfinishedSHR RaidConvertSHRToPool RaidMigrateSHR1ToSHR2 RaidUnknownStatus)
DISK_LABELS=("" Normal Initialized NotInitialized SystemPartitionFailed Crashed)
HEALTH_LABELS=("" Normal Warning Critical Failing)
OKFAIL_LABELS=("" Normal Failed)

case "$CHECK" in

    system)
        WARN="${WARN:-55}"; CRIT="${CRIT:-65}"
        snmp_get "$BASE.1.1.0" "$BASE.1.2.0" "$BASE.1.3.0" "$BASE.1.4.1.0" "$BASE.1.4.2.0" "$BASE.1.5.1.0" "$BASE.1.5.3.0"
        status="${VAL[0]}" temp="${VAL[1]}" power="${VAL[2]}" sysfan="${VAL[3]}" cpufan="${VAL[4]}" model="${VAL[5]}" ver="${VAL[6]}"
        for pair in "status:sistema" "power:fonte" "sysfan:ventoinha sistema" "cpufan:ventoinha CPU"; do
            var="${pair%%:*}"; v="${!var}"; desc="${pair#*:}"
            [[ -z "$v" ]] && continue
            PARTS+=("$desc $(label OKFAIL_LABELS "$v")")
            [[ "$v" != "1" ]] && raise 2
        done
        if [[ -n "$temp" ]]; then
            PARTS+=("$temp C")
            if ge "$temp" "$CRIT"; then raise 2; elif ge "$temp" "$WARN"; then raise 1; fi
            PERF+=("'temp'=$temp;$WARN;$CRIT;;")
        fi
        (( ${#PARTS[@]} == 0 )) && unknown "O NAS nao expoe a SYNOLOGY-SYSTEM-MIB"
        head="$model${ver:+ $ver}"
        out=""; for p in "${PARTS[@]}"; do out+="${out:+, }$p"; done
        nagios_exit "$STATE" "$head: $out" "${PERF[*]}"
        ;;

    disk)
        [[ "$DISK" -le 0 && -z "$NAME" ]] && unknown 'Indica o disco com -d N (ou -n "Disk N")'
        WARN="${WARN:-50}"; CRIT="${CRIT:-60}"
        dname="${NAME:-Disk $DISK}"
        t="$BASE.2.1.1"
        find_index "$t.2" "$dname" "Disco"
        i="$IDX"
        snmp_get "$t.3.$i" "$t.5.$i" "$t.6.$i" "$t.9.$i" "$t.11.$i" "$t.13.$i"
        model="${VAL[0]}" status="${VAL[1]}" temp="${VAL[2]}" bad="${VAL[3]}" life="${VAL[4]}" health="${VAL[5]}"

        [[ -z "$status" ]] && unknown "OID de diskStatus nao existe neste equipamento (versao do DSM?)"
        case "$status" in 1) ;; 2|3) raise 1 ;; *) raise 2 ;; esac
        PARTS+=("estado $(label DISK_LABELS "$status")")

        if [[ -n "$health" ]]; then
            PARTS+=("saude $(label HEALTH_LABELS "$health")")
            case "$health" in 1) ;; 2) raise 1 ;; *) raise 2 ;; esac
        fi
        if [[ -n "$temp" ]]; then
            PARTS+=("$temp C")
            if ge "$temp" "$CRIT"; then raise 2; elif ge "$temp" "$WARN"; then raise 1; fi
            PERF+=("'temp'=$temp;$WARN;$CRIT;;")
        fi
        # diskRemainLife: -1 / 0 = nao suportado (HDD)
        if is_int "$life" && (( life > 0 )); then
            PARTS+=("vida restante $life%")
            if (( life <= LIFE_CRIT )); then raise 2; elif (( life <= LIFE_WARN )); then raise 1; fi
            PERF+=("'life'=$life%;$LIFE_WARN:;$LIFE_CRIT:;0;100")
        fi
        # diskBadSector: -1 = nao suportado (SSD)
        if is_int "$bad" && (( bad >= 0 )); then
            (( bad > 0 )) && { PARTS+=("$bad bad sectors"); raise 1; }
            PERF+=("'bad_sectors'=$bad;1;;0;")
        fi
        out=""; for p in "${PARTS[@]}"; do out+="${out:+, }$p"; done
        nagios_exit "$STATE" "$dname ($model): $out" "${PERF[*]}"
        ;;

    raid)
        rname="${NAME:-Storage Pool 1}"
        t="$BASE.3.1.1"
        find_index "$t.2" "$rname" "Storage pool/volume"
        i="$IDX"
        snmp_get "$t.3.$i" "$t.6.$i"
        status="${VAL[0]}" hs="${VAL[1]}"
        [[ -z "$status" ]] && unknown "OID de raidStatus nao existe neste equipamento (versao do DSM?)"
        case "$status" in
            1) ;;
            11|12|21) raise 2 ;;
            *) raise 1 ;;   # reparacao, sync, scrubbing, expansao...
        esac
        text="$rname: $(label RAID_LABELS "$status")"
        perf=""
        if [[ -n "$hs" ]]; then text+=", $hs hot spare"; perf="'hotspare'=$hs;;;0;"; fi
        nagios_exit "$STATE" "$text" "$perf"
        ;;

    free)
        WARN="${WARN:-20}"; CRIT="${CRIT:-10}"
        ge "$WARN" "$CRIT" || unknown "No check Free, -c tem de ser menor ou igual a -w (sao % livre minimas)"
        vname="${NAME:-Volume 1}"
        t="$BASE.3.1.1"
        find_index "$t.2" "$vname" "Volume"
        i="$IDX"
        snmp_get "$t.4.$i" "$t.5.$i"
        free="${VAL[0]}" total="${VAL[1]}"
        [[ -z "$free" || -z "$total" ]] && unknown "OIDs raidFreeSize/raidTotalSize nao existem neste equipamento (versao do DSM?)"
        (( total > 0 )) || unknown "$vname reporta tamanho total 0"
        pct=$(awk -v f="$free" -v t="$total" 'BEGIN { printf "%.2f", f / t * 100 }')
        if le "$pct" "$CRIT"; then raise 2; elif le "$pct" "$WARN"; then raise 1; fi
        warnb=$(awk -v t="$total" -v p="$WARN" 'BEGIN { printf "%.0f", int(t * p / 100) }')
        critb=$(awk -v t="$total" -v p="$CRIT" 'BEGIN { printf "%.0f", int(t * p / 100) }')
        nagios_exit "$STATE" "$vname: $(fmt_size "$free") livres de $(fmt_size "$total") ($pct%)" \
            "'free_pct'=$pct%;$WARN:;$CRIT:;0;100 'free'=${free}B;$warnb:;$critb:;0;$total"
        ;;

    update)
        snmp_get "$BASE.1.5.3.0" "$BASE.1.5.4.0"
        ver="${VAL[0]}" u="${VAL[1]}"
        [[ -z "$u" ]] && unknown "OID de upgradeAvailable nao existe neste equipamento (versao do DSM?)"
        case "$u" in
            1) nagios_exit 1 "$ver - atualizacao do DSM disponivel" ;;
            2) nagios_exit 0 "$ver - sem atualizacoes pendentes" ;;
            *) nagios_exit 0 "$ver - nao foi possivel verificar atualizacoes (NAS sem acesso ao servidor da Synology?)" ;;
        esac
        ;;

    "") unknown "Falta -k <System|Disk|Raid|Free|Update>" ;;
    *)  unknown "Check desconhecido: $CHECK (System|Disk|Raid|Free|Update)" ;;
esac
