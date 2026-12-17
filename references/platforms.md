# Sistemas suportados

O motor detecta o gerenciador de pacotes no servidor e usa o caminho certo. Os scripts remotos são
`sh` POSIX e rodam em bash/dash, no `ash` do busybox (Alpine) e no `/bin/sh` do FreeBSD.

| | Debian / Ubuntu / Proxmox | RHEL / Alma / Rocky / Oracle / Fedora | Alpine | FreeBSD (e derivados com `pkg`) |
|---|---|---|---|---|
| Gerenciador | apt | dnf / yum | apk | pkg (+ freebsd-update no base sem pkgbase) |
| Atualizar índice | `apt-get update` | `dnf makecache` | `apk update` | `pkg update`, `pkg audit -F`, `freebsd-update fetch` |
| Pendentes | `apt-get -s dist-upgrade` | `dnf check-update` | `apk upgrade -s` | `pkg upgrade -n` + `freebsd-update updatesready` |
| De onde vêm as CVEs | OSV.dev (`Debian:N`, `Ubuntu:X.Y`) | updateinfo (errata da distro) | OSV.dev (`Alpine:vX.Y`) | `pkg audit` (VuXML do FreeBSD) |
| CVSS | registro OSV / Ubuntu | Ubuntu (por CVE) | registro OSV | Ubuntu (por CVE) |
| Onda de CVE | `apt-get install --only-upgrade <pacotes>` | `dnf upgrade <pacotes>` | `apk upgrade <pacotes>` | `pkg upgrade -y <pacotes>` |
| Atualização geral | `apt-get upgrade` / `dist-upgrade` | `dnf upgrade` | `apk upgrade` | `pkg upgrade -y` + `freebsd-update install` |
| Bloqueio por remoção | `Remv` na simulação | — | `Purging`/`Removing` na simulação | `to be REMOVED` na simulação |
| Reboot pendente | `/var/run/reboot-required` | `needs-restarting -r` | kernel instalado sem `/lib/modules/$(uname -r)` | `freebsd-version -k` ≠ `uname -r` |
| Serviços com falha | `systemctl --failed` | `systemctl --failed` | `rc-status -c` (OpenRC) | — |
| Portas | `ss` | `ss` | `netstat` do busybox | `sockstat` |
| Containers / VMs | Docker, VMs/CTs do Proxmox | Docker / Podman | Docker | jails, VMs bhyve |
| Execução no alvo | `systemd-run` | `systemd-run` | `nohup` | `nohup` |
| Root | root, `sudo -n` | root, `sudo -n` | root, `sudo -n`, `doas -n` | root, `sudo -n`, `doas -n` |

## Alpine

- O OSV indexa o Alpine pelo **nome de origem** do pacote (`o:` no `/lib/apk/db/installed`). A
  coleta faz esse mapa, então `musl-utils` conta como `musl`.
- O apk não marca o que é atualização de segurança. São marcados como segurança os pacotes cuja
  atualização some com alguma CVE no OSV.
- Onda de CVE usa `apk upgrade <pacotes>`, que atualiza só esses pacotes sem marcá-los como instalados
  explicitamente (o `/etc/apk/world` não muda).
- Em container Alpine (sem kernel próprio) o reboot nunca é marcado.

## FreeBSD

- **CVEs**: `pkg audit` usa o VuXML, a base de vulnerabilidades dos ports. Ele diz quais pacotes
  **instalados** estão vulneráveis e a quais CVEs.
  - Com versão nova no repositório: a CVE entra no plano (onda conforme a prioridade).
  - Sem versão nova: aparece como **sem correção** (`vulns`, relatório) e a skill procura mitigação.
- **Sistema base** (kernel e userland) tem dois jeitos, e a coleta detecta qual (fato `freebsd_base`):
  - **pkgbase** (padrão nas instalações e imagens do FreeBSD 15+): o base são pacotes `FreeBSD-*`
    no próprio `pkg`. Eles aparecem como pendências normais, marcados como segurança, e são
    atualizados no `pkg upgrade` da atualização geral. O `freebsd-update` não é usado.
  - **freebsd-update** (14.x e instalações antigas), só em versões `-RELEASE`:
    - A atualização do base aparece como o pacote `FreeBSD-base` e é marcada como segurança,
      porque as atualizações do base são Security Advisories e Errata.
  - Nos dois casos, o base só roda na **atualização geral** (onda 3), nunca em onda de pacote. A
    skill deve consultar os avisos de segurança do FreeBSD (palavras: "FreeBSD Security Advisory",
    "FreeBSD-SA") para dizer o que o base corrige.
  - Kernel novo só vale depois do reboot (`atualizem reiniciar`).
  - Em ZFS, o `freebsd-update` (13.2+) já cria um *boot environment* antes de instalar. É o ponto de
    retorno nativo do FreeBSD. O atualizem não cria outro.
  - `-STABLE` e `-CURRENT` sem pkgbase: só os pacotes são atualizados.
- Testado em VM: FreeBSD 14.5 (ZFS, `freebsd-update`) e 15.2 (UFS, pkgbase), das imagens oficiais.
- **Appliances**: pfSense, OPNsense e TrueNAS CORE são FreeBSD, mas têm atualizador próprio. Atualizar
  com `pkg` quebra o sistema. O preflight **bloqueia**. Use o atualizador do appliance (ou escreva uma
  especialidade para ele).
- **Jails**: o motor atualiza o host. Jails com pacotes próprios são servidores à parte: declare cada
  uma como host (SSH na jail) ou crie uma especialidade (`pkg -j <jail> upgrade`).
- **DragonFly e outros com `pkg`**: a coleta e as ondas de pacote funcionam. Não há
  `freebsd-update`, então o base fica de fora.

## Ainda não suportados

OpenBSD (`syspatch` + `pkg_add -u`), NetBSD (`pkgin`), Arch (`pacman`), SUSE (`zypper`) e Windows.
Contribuições são bem-vindas: o caminho está em [AGENTS.md](../AGENTS.md).
