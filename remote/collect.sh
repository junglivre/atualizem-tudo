#!/bin/sh
# atualizem-tudo: coleta — roda NO alvo (via `ssh host 'sh -s' < collect.sh`).
# sh POSIX: Linux (bash/dash/busybox) e FreeBSD.
# Somente leitura, exceto atualizar o índice (apt-get update, dnf makecache, apk update,
# pkg update + pkg audit -F, freebsd-update fetch) quando AT_REFRESH=1.
# Saída TSV:  K<TAB>chave<TAB>valor                       fato do sistema
#             S<TAB>stack<TAB>versão|present              stack/painel/serviço detectado
#             P<TAB>nome<TAB>atual<TAB>novo<TAB>sec(0/1)<TAB>origem   update pendente
#             R<TAB>pacote<TAB>pacote-fonte              (apt/apk) para casar com o OSV
#             A<TAB>advisory|CVE<TAB>severidade<TAB>pacote  (rpm; pkg audit no FreeBSD)
#             X<TAB>especialidade<TAB>texto      atualização disponível na stack | END
export LC_ALL=C
REFRESH="${AT_REFRESH:-1}"

k() { printf 'K\t%s\t%s\n' "$1" "$2"; }
s() { printf 'S\t%s\t%s\n' "$1" "$2"; }
have() { command -v "$1" >/dev/null 2>&1; }
svc() { systemctl is-active --quiet "$1" 2>/dev/null; }
first() { head -n1 | tr -d '\r' | cut -c1-120; }

# ---------- sistema ----------
OS=$(uname -s)
OSR="${AT_OS_RELEASE:-/etc/os-release}"   # AT_OS_RELEASE: só para os testes
if [ -r "$OSR" ]; then . "$OSR"
elif [ -r /usr/local/etc/os-release ]; then . /usr/local/etc/os-release; fi
if [ "$OS" = FreeBSD ] && [ -z "${ID:-}" ]; then
  ID=freebsd; VERSION_ID=$(freebsd-version -u 2>/dev/null | cut -d- -f1); PRETTY_NAME="FreeBSD $(freebsd-version -u 2>/dev/null)"
fi
k os_id "${ID:-unknown}"
k os_version "${VERSION_ID:-}"
k os_name "${PRETTY_NAME:-}"
k os_kernel_name "$OS"
k hostname "$(hostname 2>/dev/null)"
k kernel "$(uname -r)"
k arch "$(uname -m)"
k euid "$(id -u)"
k fqdn "$(hostname -f 2>/dev/null)"
hash256() { if have sha256sum; then sha256sum | cut -c1-10; else sha256 -q | cut -c1-10; fi; }
k disk_pct "$(df -P / 2>/dev/null | awk 'NR==2{gsub("%","",$5);print $5}')"
if [ "$OS" = FreeBSD ]; then
  bt=$(sysctl -n kern.boottime 2>/dev/null | sed 's/.*sec = \([0-9]*\).*/\1/')
  [ -n "$bt" ] && k uptime_s "$(( $(date +%s) - bt ))"
  k virt "$(sysctl -n kern.vm_guest 2>/dev/null)"
  m=$(cat /etc/hostid 2>/dev/null); [ -n "$m" ] && k mid "$(printf %s "$m" | hash256)"
  k cpus "$(sysctl -n hw.ncpu 2>/dev/null)"
  k mem_mb "$(( $(sysctl -n hw.physmem 2>/dev/null || echo 0) / 1048576 ))"
  k ips "$(ifconfig 2>/dev/null | awk '/^[a-z]/{i=$1; sub(":","",i)} $1=="inet" && $2!="127.0.0.1"{print i"="$2}' | tr '\n' ',' | sed 's/,$//')"
  k listen "$(sockstat -46l 2>/dev/null | awk '$5 ~ /^tcp/ {n=split($6,a,":"); print a[n]}' | sort -un | tr '\n' ',' | sed 's/,$//')"
  [ -r /etc/platform ] && k appliance "$(head -n1 /etc/platform)"        # pfSense
  [ -d /usr/local/opnsense ] && k appliance opnsense
  [ -r /etc/version ] && grep -qi truenas /etc/version 2>/dev/null && k appliance truenas
  nj=$(jls name 2>/dev/null | wc -l | tr -d ' ')
  [ "${nj:-0}" -gt 0 ] && s jails "$nj: $(jls name 2>/dev/null | head -20 | tr '\n' ',' | sed 's/,$//')"
  nv=$(ls /dev/vmm 2>/dev/null | wc -l | tr -d ' ')
  [ "${nv:-0}" -gt 0 ] && s bhyve "$nv VM(s)"
else
  k uptime_s "$(cut -d. -f1 /proc/uptime 2>/dev/null)"
  v=$(systemd-detect-virt 2>/dev/null); k virt "${v:-unknown}"
  m=$(cat /etc/machine-id 2>/dev/null); [ -n "$m" ] && k mid "$(printf %s "$m" | hash256)"
  have pvecm && k pve_cluster "$(pvecm status 2>/dev/null | awk '/^Name:/{print $2; exit}')"
  k cpus "$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null)"
  k mem_mb "$(awk '/MemTotal/{printf "%d",$2/1024}' /proc/meminfo 2>/dev/null)"
  have systemctl && k failed_units "$(systemctl --failed --no-legend 2>/dev/null | wc -l | tr -d ' ')"
  have rc-status && k failed_units "$(rc-status -c 2>/dev/null | grep -c '\[')"
  k ips "$(ip -o -4 addr show scope global 2>/dev/null | awk '$2 !~ /^(docker|br-|veth|virbr|cni|flannel|lo)/ {print $2"="$4}' | tr '\n' ',' | sed 's/,$//')"
  k mesh "$(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | sed 's/@.*//' | awk '/^tailscale/{a["tailscale"]=1} /^(wt0|nb-)/{a["netbird"]=1} /^(tun|tap)[0-9]/{a["tun/ovpn"]=1} /^wg/{a["wireguard"]=1} END{for(x in a) printf "%s,",x}' | sed 's/,$//')"
  if have ss; then
    k listen "$(ss -tlnH 2>/dev/null | awk '{n=split($4,a,":"); print a[n]}' | sort -un | tr '\n' ',' | sed 's/,$//')"
  else
    k listen "$(netstat -tln 2>/dev/null | awk '$1 ~ /^tcp/ {n=split($4,a,":"); print a[n]}' | sort -un | tr '\n' ',' | sed 's/,$//')"
  fi
fi

# ---------- painéis / plataformas ----------
[ -x /usr/local/directadmin/directadmin ] && s directadmin "$(/usr/local/directadmin/directadmin v 2>/dev/null | first)"
[ -d /usr/local/CyberCP ] && s cyberpanel present
[ -d /usr/local/hestia ] && s hestia present
[ -d /www/server/panel ] && s aapanel present
have clpctl && s cloudpanel present
[ -r /etc/webmin/version ] && s webmin "$(first < /etc/webmin/version)"
[ -d /usr/local/ispconfig ] && s ispconfig present
[ -d /opt/zimbra ] && s zimbra present
[ -d /opt/gitlab ] && s gitlab present
[ -d /usr/lib/unifi ] && s unifi present
[ -d /var/www/nextcloud ] && s nextcloud present

# ---------- containers / virtualização ----------
if have docker; then
  s docker "$(docker --version 2>/dev/null | sed 's/Docker version //;s/,.*//')"
  n=$(docker ps -q 2>/dev/null | wc -l | tr -d ' ')
  s docker-containers "$n: $(docker ps --format '{{.Names}}' 2>/dev/null | head -20 | tr '\n' ',' | sed 's/,$//')"
fi
have podman && s podman "$(podman --version 2>/dev/null | awk '{print $3}')"
have k3s && s k3s "$(k3s --version 2>/dev/null | first)"
have microk8s && s microk8s present
have lxc && s lxd present
have virsh && s libvirt "$(virsh --version 2>/dev/null | first)"

# ---------- runtimes / web / bancos ----------
PM2=$(command -v pm2 2>/dev/null)
[ -z "$PM2" ] && PM2=$(ls /root/.nvm/versions/node/*/bin/pm2 /home/*/.nvm/versions/node/*/bin/pm2 /usr/local/lib/node_modules/pm2/bin/pm2 2>/dev/null | head -1)
if [ -n "$PM2" ]; then
  PD=$(dirname "$PM2")
  apps=$(PATH="$PD:$PATH" "$PM2" jlist 2>/dev/null | grep -o '"pid":[0-9]*,"name":"[^"]*"' | sed 's/.*"name":"//;s/"$//' | sort -u | head -20 | tr '\n' ',' | sed 's/,$//')
  s pm2 "$(PATH="$PD:$PATH" "$PM2" -v 2>/dev/null | tail -1) apps: $apps"
fi
have node && s node "$(node -v 2>/dev/null)"
have php && s php "$(php -r 'echo PHP_VERSION;' 2>/dev/null)"
[ -d /etc/php ] && s php-fpm-dirs "$(ls /etc/php 2>/dev/null | tr '\n' ',' | sed 's/,$//')"
have nginx && s nginx "$(nginx -v 2>&1 | sed 's/.*\///')"
have apache2 && s apache "$(apache2 -v 2>/dev/null | sed -n 's/.*Apache\///p' | cut -d' ' -f1)"
have httpd && s apache "$(httpd -v 2>/dev/null | sed -n 's/.*Apache\///p' | cut -d' ' -f1)"
have caddy && s caddy "$(caddy version 2>/dev/null | first)"
have haproxy && s haproxy "$(haproxy -v 2>/dev/null | first)"
have mariadbd && s mariadb "$(mariadbd --version 2>/dev/null | first)"
have mysqld && s mysql "$(mysqld --version 2>/dev/null | first)"
have psql && s postgresql "$(psql -V 2>/dev/null | first)"
have redis-server && s redis "$(redis-server -v 2>/dev/null | sed 's/.*v=\([^ ]*\).*/\1/')"
have mongod && s mongodb "$(mongod --version 2>/dev/null | first)"
have postfix && s postfix present
have exim4 && s exim present
have dovecot && s dovecot present
T=""; have timeout && T="timeout 15"
w=$($T find /var/www /home /srv -maxdepth 4 -name wp-config.php 2>/dev/null | wc -l | tr -d ' ')
[ "${w:-0}" -gt 0 ] && s wordpress "$w site(s)"

# ---------- rede / agentes / segurança ----------
have tailscale && s tailscale "$(tailscale version 2>/dev/null | first)"
have netbird && s netbird "$(netbird version 2>/dev/null | first)"
have openvpn && s openvpn "$(openvpn --version 2>/dev/null | first | awk '{print $2}')"
have wg && [ -n "$(wg show interfaces 2>/dev/null)" ] && s wireguard "$(wg show interfaces 2>/dev/null | wc -w | tr -d ' ') interface(s)"
have cloudflared && s cloudflared "$(cloudflared --version 2>/dev/null | first)"
svc tacticalagent && s tacticalrmm-agent active
svc wazuh-agent && s wazuh-agent active
if svc zabbix-agent || svc zabbix-agent2; then s zabbix-agent active; fi
if svc hbbs || svc hbbr; then s rustdesk-server active; fi
svc anydesk && s anydesk active
svc fail2ban && s fail2ban active
svc crowdsec && s crowdsec active
[ -d /etc/csf ] && s csf present
have ufw && s ufw "$(ufw status 2>/dev/null | first)"
have certbot && s certbot "$(certbot --version 2>/dev/null | awk '{print $2}')"

# @@ESPECIALIDADES@@  (detecção gerada de experts/*/expert.toml)

# ---------- updates ----------
if have apt-get; then
  k pkg_mgr apt
  if [ "$REFRESH" = 1 ]; then
    u=$(apt-get update -q 2>&1) || k refresh_failed 1
    # repositório com erro esconde atualizações: vira aviso no inventário
    rf=$(printf '%s\n' "$u" | awk '/^(Err|E:|W: Failed)/' | grep -oE 'https?://[^ ]+' | sort -u | head -5 | tr '\n' ' ')
    [ -n "$rf" ] && k repo_falhou "$rf"
  fi
  [ -f /var/run/reboot-required ] && k reboot_required 1 || k reboot_required 0
  dpkg -s unattended-upgrades >/dev/null 2>&1 && k unattended 1 || k unattended 0
  k held "$(apt-mark showhold 2>/dev/null | wc -l | tr -d ' ')"
  st=$(stat -c %Y /var/lib/apt/periodic/update-success-stamp 2>/dev/null) && k apt_index_ts "$st"
  l=$(grep -h '^Start-Date' /var/log/apt/history.log 2>/dev/null | tail -1 | sed 's/^Start-Date: *//') && k last_apt_run "$l"
  SIM=$(apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null)
  # pacote → pacote-fonte (o OSV indexa Debian/Ubuntu pelo nome do fonte)
  NAMES=$(printf '%s\n' "$SIM" | awk '/^Inst /{print $2}')
  [ -n "$NAMES" ] && dpkg-query -W -f='R\t${Package}\t${source:Package}\n' $NAMES 2>/dev/null
  printf '%s\n' "$SIM" | awk '
    /^Inst / {
      name = $2; cur = ""
      if (substr($3, 1, 1) == "[") cur = substr($3, 2, length($3) - 2)
      inner = ""
      if (match($0, /\(.*\)/)) inner = substr($0, RSTART + 1, RLENGTH - 2)
      sub(/ \[[^]]*\]$/, "", inner)
      n = index(inner, " ")
      if (n) { nw = substr(inner, 1, n - 1); org = substr(inner, n + 1) } else { nw = inner; org = "" }
      sec = (org ~ /[Ss]ecurity/) ? 1 : 0
      printf "P\t%s\t%s\t%s\t%d\t%s\n", name, cur, nw, sec, org
    }'
elif have dnf || have yum; then
  PM=dnf; have dnf || PM=yum
  k pkg_mgr "$PM"
  if [ "$REFRESH" = 1 ]; then
    rf=$($PM -q makecache 2>&1 | grep -oE "repo '[^']+'|repo [A-Za-z0-9_.-]+" | sort -u | head -5 | tr '\n' ' ')
    [ -n "$rf" ] && k repo_falhou "$rf"
  fi
  $PM -q --setopt=skip_if_unavailable=True check-update 2>/dev/null | awk 'NF >= 3 && $1 ~ /\./ { printf "P\t%s\t\t%s\t0\t%s\n", $1, $2, $3 }'
  $PM -q --setopt=skip_if_unavailable=True updateinfo list security 2>/dev/null | awk '$2 ~ /Sec\./ { printf "A\t%s\t%s\t%s\n", $1, $2, $3 }'
  # mesmas linhas com o ID da CVE (para cruzar com o CISA KEV e o EPSS)
  $PM -q --setopt=skip_if_unavailable=True updateinfo list --with-cve security 2>/dev/null | awk '$1 ~ /^CVE-/ && $2 ~ /Sec\./ { printf "A\t%s\t%s\t%s\n", $1, $2, $3 }'
  if have needs-restarting; then
    needs-restarting -r >/dev/null 2>&1; rc=$?
    [ "$rc" -eq 1 ] && k reboot_required 1 || k reboot_required 0
  fi
elif have apk; then
  k pkg_mgr apk
  if [ "$REFRESH" = 1 ]; then
    u=$(apk update 2>&1) || k refresh_failed 1
    rf=$(printf '%s\n' "$u" | grep -iE 'WARNING|ERROR' | grep -oE 'https?://[^ :]+' | sort -u | head -5 | tr '\n' ' ')
    [ -n "$rf" ] && k repo_falhou "$rf"
  fi
  # pacote → origem (o OSV indexa o Alpine pelo nome de origem)
  awk '/^P:/{p=substr($0,3)} /^o:/{printf "R\t%s\t%s\n", p, substr($0,3)}' /lib/apk/db/installed 2>/dev/null
  apk upgrade -s 2>/dev/null | awk '/ Upgrading / {
      n = $3; v = $0; sub(/.*\(/, "", v); sub(/\).*/, "", v); split(v, a, " -> ")
      printf "P\t%s\t%s\t%s\t0\talpine\n", n, a[1], a[2] }'
  # kernel novo instalado e ainda não carregado (só se houver pacote de kernel)
  if apk info -e linux-lts linux-virt linux-edge linux-rpi >/dev/null 2>&1 && [ ! -d "/lib/modules/$(uname -r)" ]; then
    k reboot_required 1
  else
    k reboot_required 0
  fi
elif have pkg && [ "$OS" != Linux ]; then
  k pkg_mgr pkg
  export ASSUME_ALWAYS_YES=yes
  if [ "$REFRESH" = 1 ]; then
    u=$(pkg update -q 2>&1) || k refresh_failed 1
    rf=$(printf '%s\n' "$u" | grep -oE 'Unable to update repository [^ ]+|https?://[^ ]+' | sort -u | head -5 | tr '\n' ' ')
    [ -n "$rf" ] && k repo_falhou "$rf"
    pkg audit -F -q >/dev/null 2>&1   # baixa o VuXML (base de vulnerabilidades do FreeBSD)
  fi
  # vulnerabilidades dos pacotes instalados (VuXML): A<TAB>CVE<TAB>vuxml<TAB>pacote
  pkg audit 2>/dev/null | awk '
    / is vulnerable:$/ { p = $1; sub(/-[^-]*$/, "", p); next }
    $1 == "CVE:" && p != "" { printf "A\t%s\tvuxml\t%s\n", $2, p }
    /^$/ { p = "" }'
  pkg upgrade -n -U 2>/dev/null | awk '
    /to be UPGRADED:/ { up = 1; next }
    /^[A-Za-z]/ { up = 0 }
    up && /: .* -> / { n = $1; sub(/:$/, "", n); printf "P\t%s\t%s\t%s\t0\tpkg\n", n, $2, $4 }'
  # sistema base: pkgbase (FreeBSD-* no próprio pkg, padrão no 15+) ou freebsd-update (RELEASE)
  if [ "$OS" = FreeBSD ] && pkg info -e FreeBSD-runtime 2>/dev/null; then
    k freebsd_base pkgbase
  elif [ "$OS" = FreeBSD ] && have freebsd-update && freebsd-version -u 2>/dev/null | grep -q RELEASE; then
    k freebsd_base freebsd-update
    if [ "$REFRESH" = 1 ]; then
      PAGER=cat freebsd-update --not-running-from-cron fetch >/dev/null 2>&1
    fi
    if freebsd-update updatesready >/dev/null 2>&1; then
      printf 'P\tFreeBSD-base\t%s\t(freebsd-update)\t1\tfreebsd-update\n' "$(freebsd-version -u)"
    fi
  fi
  if [ "$OS" = FreeBSD ]; then
    [ "$(freebsd-version -k 2>/dev/null)" != "$(uname -r)" ] && k reboot_required 1 || k reboot_required 0
  fi
else
  k pkg_mgr unsupported
fi

# serviços que ainda rodam a biblioteca antiga (o patch só vale depois de reiniciá-los)
if have needrestart; then
  r=$(needrestart -b -r l 2>/dev/null)
  k svc_restart "$(printf '%s\n' "$r" | awk -F': ' '/^NEEDRESTART-SVC/{print $2}' | tr '\n' ',' | sed 's/,$//')"
  k kernel_status "$(printf '%s\n' "$r" | awk -F': ' '/^NEEDRESTART-KSTA/{print $2}')"
fi

printf 'END\n'
