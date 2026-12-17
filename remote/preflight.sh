#!/bin/sh
# atualizem-tudo: preflight/pós-check — roda NO alvo (via ssh 'sh -s').
# AT_MODO=pre  : checagens que BLOQUEIAM a atualização + estado de referência
# AT_MODO=post : só o estado atual (para comparar com a referência) + sanidade do dpkg
# AT_UPG       : upgrade (nunca remove pacotes) | dist-upgrade
# AT_PACOTES   : se definido, simula só esses pacotes (onda de CVE)
# Saída TSV: K chave valor | B motivo-de-bloqueio | W aviso | F unit-falha | L porta | H porta código-http
export LC_ALL=C
MODO="${AT_MODO:-pre}"
UPG="${AT_UPG:-upgrade}"
PKGS="${AT_PACOTES:-}"
k() { printf 'K\t%s\t%s\n' "$1" "$2"; }
b() { printf 'B\t%s\n' "$1"; }
w() { printf 'W\t%s\n' "$1"; }
have() { command -v "$1" >/dev/null 2>&1; }
OS=$(uname -s)
export ASSUME_ALWAYS_YES=yes
# portas TCP escutando (ss, netstat do busybox ou sockstat do FreeBSD)
portas() {
  if have ss; then ss -tlnH 2>/dev/null | awk '{n=split($4,a,":"); print a[n]}'
  elif [ "$OS" = FreeBSD ]; then sockstat -46l 2>/dev/null | awk '$5 ~ /^tcp/ {n=split($6,a,":"); print a[n]}'
  else netstat -tln 2>/dev/null | awk '$1 ~ /^tcp/ {n=split($4,a,":"); print a[n]}'; fi | sort -un
}

[ "$(id -u)" = 0 ] || b "não é root (use sudo = true na config)"

if [ "$MODO" = pre ]; then
  r=$(df -Pk / | awk 'NR==2{print int($4/1024)}'); k free_root_mb "$r"
  [ "${r:-0}" -lt 1500 ] && b "pouco espaço em / (${r}MB livres)"
  if mountpoint -q /boot 2>/dev/null; then
    bm=$(df -Pk /boot | awk 'NR==2{print int($4/1024)}'); k free_boot_mb "$bm"
    [ "${bm:-0}" -lt 150 ] && b "pouco espaço em /boot (${bm}MB livres)"
  fi
  if have apt-get; then
    dpkg --audit 2>/dev/null | grep -q . && b "dpkg --audit com pendências"
    if have fuser && fuser /var/lib/dpkg/lock-frontend /var/lib/apt/lists/lock >/dev/null 2>&1; then b "apt/dpkg em uso por outro processo"; fi
    apt-get update -qq >/dev/null 2>&1 || w "apt-get update falhou (índice pode estar velho)"
    apt-get check >/dev/null 2>&1 || b "apt-get check falhou"
    if [ -n "$PKGS" ]; then
      # shellcheck disable=SC2086
      sim=$(apt-get -s -o Debug::NoLocking=1 install --only-upgrade $PKGS 2>/dev/null)
    else
      sim=$(apt-get -s -o Debug::NoLocking=1 "$UPG" 2>/dev/null)
    fi
    rm=$(printf '%s\n' "$sim" | grep -c '^Remv'); k removals "$rm"
    [ "$rm" -gt 0 ] && b "a atualização removeria $rm pacote(s): $(printf '%s\n' "$sim" | awk '/^Remv/{print $2}' | head -5 | tr '\n' ' ')"
    k pending "$(printf '%s\n' "$sim" | grep -c '^Inst')"
    k held "$(apt-mark showhold 2>/dev/null | wc -l | tr -d ' ')"
  elif have dnf || have yum; then
    PM=dnf; have dnf || PM=yum
    $PM -q repolist >/dev/null 2>&1 || b "$PM repolist falhou"
    k pending "$($PM -q --setopt=skip_if_unavailable=True check-update $PKGS 2>/dev/null | awk 'NF>=3 && $1 ~ /\./' | wc -l | tr -d ' ')"
  elif have apk; then
    apk update -q >/dev/null 2>&1 || w "apk update falhou (índice pode estar velho)"
    # shellcheck disable=SC2086
    sim=$(apk upgrade -s $PKGS 2>&1)
    printf '%s\n' "$sim" | grep -q '^ERROR' && b "apk: $(printf '%s\n' "$sim" | grep -m1 '^ERROR')"
    rm=$(printf '%s\n' "$sim" | grep -cE ' (Purging|Removing) '); k removals "$rm"
    [ "$rm" -gt 0 ] && b "a atualização removeria $rm pacote(s): $(printf '%s\n' "$sim" | awk '/ (Purging|Removing) /{print $3}' | head -5 | tr '\n' ' ')"
    k pending "$(printf '%s\n' "$sim" | grep -c ' Upgrading ')"
  elif have pkg && [ "$OS" != Linux ]; then
    for ap in /etc/platform /usr/local/opnsense; do
      [ -e "$ap" ] && b "appliance (pfSense/OPNsense): use o atualizador do próprio sistema, não o pkg"
    done
    [ -r /etc/version ] && grep -qi truenas /etc/version 2>/dev/null && b "TrueNAS: use o atualizador do próprio sistema"
    pkg -N >/dev/null 2>&1 || b "pkg não inicializado"
    pkg update -q >/dev/null 2>&1 || w "pkg update falhou (catálogo pode estar velho)"
    # shellcheck disable=SC2086
    sim=$(pkg upgrade -n -U $PKGS 2>&1)
    rm=$(printf '%s\n' "$sim" | awk '/to be REMOVED:/{r=1;next} /^[A-Za-z]/{r=0} r && NF' | wc -l | tr -d ' '); k removals "$rm"
    [ "$rm" -gt 0 ] && b "a atualização removeria $rm pacote(s): $(printf '%s\n' "$sim" | awk '/to be REMOVED:/{r=1;next} /^[A-Za-z]/{r=0} r && NF{print $1}' | head -5 | tr '\n' ' ')"
    k pending "$(printf '%s\n' "$sim" | awk '/to be UPGRADED:/{u=1;next} /^[A-Za-z]/{u=0} u && / -> /' | wc -l | tr -d ' ')"
    k vulneraveis "$(pkg audit -q 2>/dev/null | wc -l | tr -d ' ')"
    if [ "$OS" = FreeBSD ] && [ -z "$PKGS" ] && ! pkg info -e FreeBSD-runtime 2>/dev/null \
       && freebsd-update updatesready >/dev/null 2>&1; then
      k base_pendente 1
    fi
  else
    b "gerenciador de pacotes não suportado"
  fi
  if have pveversion; then
    k pve "$(pveversion | head -n1)"
    if [ -f /etc/pve/corosync.conf ] && have pvecm; then
      pvecm status 2>/dev/null | grep -qi 'Quorate: *Yes' && k quorate 1 || b "cluster Proxmox sem quorum"
    fi
    pgrep -x vzdump >/dev/null 2>&1 && b "backup (vzdump) em andamento"
    k running_vms "$(qm list 2>/dev/null | grep -c running)"
    k running_cts "$(pct list 2>/dev/null | grep -c running)"
  fi
  if have zpool; then
    zh=$(zpool list -H -o name,health 2>/dev/null | awk '$2!="ONLINE"{print $1"="$2}' | tr '\n' ' ')
    [ -n "$zh" ] && b "zpool não ONLINE: $zh"
    z=$(zpool status -x 2>/dev/null)
    case "$z" in "all pools are healthy"|"no pools available"|"") ;; *) w "zpool com alertas: $(printf '%s\n' "$z" | grep -m1 'pool:' | tr -s ' ')" ;; esac
  fi
  [ -r /usr/local/psa/version ] && k plesk "$(awk '{print $1}' /usr/local/psa/version)"
  [ -r /usr/local/cpanel/version ] && k cpanel "$(head -n1 /usr/local/cpanel/version)"
fi

if [ "$MODO" = post ]; then
  dpkg --audit 2>/dev/null | grep -q . && b "dpkg --audit com pendências após a atualização"
  if have apt-get; then
    k remaining "$(apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | grep -c '^Inst')"
  elif have apk; then
    k remaining "$(apk upgrade -s 2>/dev/null | grep -c ' Upgrading ')"
  elif have pkg && [ "$OS" != Linux ]; then
    k remaining "$(pkg upgrade -n -U 2>/dev/null | awk '/to be UPGRADED:/{u=1;next} /^[A-Za-z]/{u=0} u && / -> /' | wc -l | tr -d ' ')"
    k vulneraveis "$(pkg audit -q 2>/dev/null | wc -l | tr -d ' ')"
  fi
  [ -r /usr/local/psa/version ] && k plesk "$(awk '{print $1}' /usr/local/psa/version)"
  [ -r /usr/local/cpanel/version ] && k cpanel "$(head -n1 /usr/local/cpanel/version)"
  if [ -f /var/run/reboot-required ]; then k reboot_required 1
  elif have needs-restarting && ! needs-restarting -r >/dev/null 2>&1; then k reboot_required 1
  elif [ "$OS" = FreeBSD ] && [ "$(freebsd-version -k 2>/dev/null)" != "$(uname -r)" ]; then k reboot_required 1
  elif have apk && apk info -e linux-lts linux-virt linux-edge linux-rpi >/dev/null 2>&1 \
       && [ ! -d "/lib/modules/$(uname -r)" ]; then k reboot_required 1
  else k reboot_required 0; fi
  if have needrestart; then
    k svc_restart "$(needrestart -b -r l 2>/dev/null | awk -F': ' '/^NEEDRESTART-SVC/{print $2}' | tr '\n' ',' | sed 's/,$//')"
  fi
fi

# ---- estado de referência / estado atual ----
# session-*.scope são sessões de usuário encerradas: ruído, não serviço quebrado
have systemctl && systemctl --failed --no-legend --plain 2>/dev/null | awk '$1 !~ /^session-.*\.scope$/ {print "F\t"$1}'
# OpenRC (Alpine): serviços que caíram
have rc-status && rc-status -c 2>/dev/null | awk '/\[/ {print "F\t"$1}'
P=$(portas)
printf '%s\n' "$P" | awk 'NF{print "L\t"$1}'
if have curl; then
  printf '%s\n' "$P" | grep -qx 80  && printf 'H\t80\t%s\n'  "$(curl -s -o /dev/null -m 8 -w '%{http_code}' http://127.0.0.1:80/ 2>/dev/null)"
  printf '%s\n' "$P" | grep -qx 443 && printf 'H\t443\t%s\n' "$(curl -sk -o /dev/null -m 8 -w '%{http_code}' https://127.0.0.1:443/ 2>/dev/null)"
fi
have docker && docker ps --format '{{.Names}}' 2>/dev/null | awk '{print "C\t"$1}'
have qm && qm list 2>/dev/null | awk 'NR>1 && $3=="running"{print "V\tvm"$1}'
have pct && pct list 2>/dev/null | awk 'NR>1 && $2=="running"{print "V\tct"$1}'
# FreeBSD: jails e VMs bhyve rodando
[ "$OS" = FreeBSD ] && have jls && jls name 2>/dev/null | awk 'NF{print "C\tjail:"$1}'
[ "$OS" = FreeBSD ] && [ -e /dev/vmm ] && ls /dev/vmm 2>/dev/null | awk 'NF{print "V\tbhyve:"$1}'
printf 'END\n'
