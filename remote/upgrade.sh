#!/bin/sh
# atualizem-tudo: atualização — roda NO alvo, dentro de `systemd-run` (sobrevive à queda do ssh).
# NUNCA reinicia a máquina. Variáveis:
#   AT_UPG=upgrade|dist-upgrade   AT_PACOTES="p1 p2" (só esses; onda de CVE)
#   AT_STACKS=1 roda as especialidades (Plesk, cPanel…) — só fora de onda de pacotes
#   AT_SERVICOS=listar|reiniciar   AT_EXCLUDE (dnf)
#   AT_HOSTS_PIN="nome=ip" fixa um nome no /etc/hosts SÓ durante a execução (CDN com defeito)
export LC_ALL=C DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
case "${AT_SERVICOS:-listar}" in reiniciar) export NEEDRESTART_MODE=a ;; *) export NEEDRESTART_MODE=l ;; esac
have() { command -v "$1" >/dev/null 2>&1; }
UPG="${AT_UPG:-upgrade}"
PKGS="${AT_PACOTES:-}"
EXC=""; [ -n "${AT_EXCLUDE:-}" ] && EXC="--exclude=$AT_EXCLUDE"
if [ -n "${AT_HOSTS_PIN:-}" ]; then
  printf '%s %s # atualizem-tudo-temp\n' "${AT_HOSTS_PIN#*=}" "${AT_HOSTS_PIN%%=*}" >> /etc/hosts
  trap 'sed -i "/# atualizem-tudo-temp$/d" /etc/hosts' EXIT
  echo "AT-PIN ${AT_HOSTS_PIN}"
fi
echo "AT-START $(date -Is) modo=$UPG pacotes=${PKGS:-todos}"
rc=0
# @@ESPECIALIDADES_ANTES@@
APTO="-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"

if have apt-get; then
  apt-get update -qq || rc=$?
  if [ "$rc" -eq 0 ]; then
    if [ -n "$PKGS" ]; then
      # shellcheck disable=SC2086
      apt-get -y $APTO install --only-upgrade $PKGS || rc=$?
    else
      # shellcheck disable=SC2086
      apt-get -y $APTO "$UPG" || rc=$?
    fi
  fi
elif have dnf; then
  # shellcheck disable=SC2086
  dnf -y --setopt=skip_if_unavailable=True upgrade --refresh $EXC $PKGS || rc=$?
elif have yum; then
  # shellcheck disable=SC2086
  yum -y --setopt=skip_if_unavailable=True update $EXC $PKGS || rc=$?
else
  echo "gerenciador de pacotes não suportado"; rc=2
fi
echo "AT-OS rc=$rc"

# @@ESPECIALIDADES_DEPOIS@@  (gerado de experts/*/expert.toml)
echo "AT-DONE rc=$rc"
