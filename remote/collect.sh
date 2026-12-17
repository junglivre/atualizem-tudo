#!/bin/sh
# atualizem-tudo: coleta — roda NO alvo (via `ssh host 'sh -s' < collect.sh`).
# Somente leitura, exceto `apt-get update` quando AT_REFRESH=1.
# Saída TSV:  K<TAB>chave<TAB>valor                       fato do sistema
#             S<TAB>stack<TAB>versão|present              stack/painel/serviço detectado
#             P<TAB>nome<TAB>atual<TAB>novo<TAB>sec(0/1)<TAB>origem   update pendente
#             R<TAB>pacote<TAB>pacote-fonte              (apt) para casar com o OSV
#             A<TAB>advisory|CVE<TAB>severidade<TAB>pacote  (rpm)
#             X<TAB>especialidade<TAB>texto      atualização disponível na stack | END
export LC_ALL=C
REFRESH="${AT_REFRESH:-1}"

k() { printf 'K\t%s\t%s\n' "$1" "$2"; }
s() { printf 'S\t%s\t%s\n' "$1" "$2"; }
have() { command -v "$1" >/dev/null 2>&1; }
svc() { systemctl is-active --quiet "$1" 2>/dev/null; }
first() { head -n1 | tr -d '\r' | cut -c1-120; }

# ---------- sistema ----------
if [ -r /etc/os-release ]; then . /etc/os-release; fi
k os_id "${ID:-unknown}"
k os_version "${VERSION_ID:-}"
k os_name "${PRETTY_NAME:-}"
k hostname "$(hostname 2>/dev/null)"
k kernel "$(uname -r)"
k arch "$(uname -m)"
k uptime_s "$(cut -d. -f1 /proc/uptime 2>/dev/null)"
v=$(systemd-detect-virt 2>/dev/null); k virt "${v:-unknown}"
k euid "$(id -u)"
k fqdn "$(hostname -f 2>/dev/null)"
m=$(cat /etc/machine-id 2>/dev/null); [ -n "$m" ] && k mid "$(printf %s "$m" | sha256sum | cut -c1-10)"
have pvecm && k pve_cluster "$(pvecm status 2>/dev/null | awk '/^Name:/{print $2; exit}')"
k cpus "$(nproc 2>/dev/null)"
k mem_mb "$(awk '/MemTotal/{printf "%d",$2/1024}' /proc/meminfo 2>/dev/null)"
k disk_pct "$(df -P / 2>/dev/null | awk 'NR==2{gsub("%","",$5);print $5}')"
have systemctl && k failed_units "$(systemctl --failed --no-legend 2>/dev/null | wc -l | tr -d ' ')"
k ips "$(ip -o -4 addr show scope global 2>/dev/null | awk '$2 !~ /^(docker|br-|veth|virbr|cni|flannel|lo)/ {print $2"="$4}' | tr '\n' ',' | sed 's/,$//')"
k mesh "$(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | sed 's/@.*//' | awk '/^tailscale/{a["tailscale"]=1} /^(wt0|nb-)/{a["netbird"]=1} /^(tun|tap)[0-9]/{a["tun/ovpn"]=1} /^wg/{a["wireguard"]=1} END{for(x in a) printf "%s,",x}' | sed 's/,$//')"
k listen "$(ss -tlnH 2>/dev/null | awk '{n=split($4,a,":"); print a[n]}' | sort -un | tr '\n' ',' | sed 's/,$//')"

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
have wg && s wireguard present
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
