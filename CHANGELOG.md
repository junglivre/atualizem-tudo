# Changelog

## 0.3.1 — 2026-12-17

- `atualizem configurar` com config existente não sobrescreve mais: revisa e lista as opções do
  exemplo que a config ainda não define (`--json` para a skill). `--forcar` guarda cópia antes.
- SKILL.md: "configura de novo" e "atualiza a skill" sem perder a config.
- **Correção: nenhum aviso era enviado.** `notify.enviar` usava um nome inexistente e quebrava em
  todo canal (vigiar e avisar-teste).
- Aviso novo: agrupado por CVE, KEV primeiro, com prioridade, CVSS, EPSS, resumo, pacote com versão
  atual → nova, se tem atualização ou está sem correção, e os servidores afetados.
- Segredos em `~/.config/atualizem-tudo/segredos.env` (para o timer e o modo remoto).
- `atualizem telegram-chats` acha o `chat_id`; `avisar-teste` manda uma amostra real
  (`--so-mostrar` só imprime).
- "atualizem tudo!" sozinho segue a config, como `/atualizem-tudo`.

## 0.3.0 — 2026-12-17

- `atualizem adicionar`, `remover` e `definir`: cadastram servidores e mudam a política sem abrir o
  arquivo. Preservam os comentários, validam antes de gravar (desfazem se a config não carregar),
  testam o acesso do host novo e, no modo remoto, reenviam a config ao servidor de controle.
- Chave SSH dedicada da ferramenta, a mesma para todos os servidores (`[ssh] chave`, `so_chave`):
  `atualizem chave criar | instalar | mostrar`. No modo remoto a chave é gerada no servidor de
  controle e a parte privada não sai de lá. Funciona com `jump`. A skill sugere isso só no setup inicial.
- FreeBSD 15+ com **pkgbase**: o base vem em pacotes `FreeBSD-*` no `pkg` (marcados como
  segurança, atualizados na onda geral) e o `freebsd-update` não é chamado. Fato `freebsd_base`.
- FreeBSD testado em VM real, com as imagens oficiais: 14.5 (ZFS, `freebsd-update`) e 15.2 (UFS,
  pkgbase). Coleta, CVEs do `pkg audit`, ondas 1-2-3 aplicadas, base atualizado e reboot verificado.
- Correção: jails, bhyve e WireGuard só contam como stack quando há jail, VM ou interface ativa
  (o `wg` vem no base do FreeBSD 14+).

## 0.2.0 — 2026-12-17

- **Alpine (apk)**: coleta, CVEs pelo OSV.dev (`Alpine:vX.Y`, por pacote de origem), ondas com
  `apk upgrade <pacotes>`, bloqueio de remoção, kernel pendente, serviços OpenRC com falha.
- **FreeBSD (pkg)**: coleta, CVEs pelo `pkg audit` (VuXML) com CVSS do Ubuntu, CVE sem versão nova
  marcada como "sem correção", ondas com `pkg upgrade <pacotes>`, sistema base com `freebsd-update`
  na atualização geral, reboot pendente, jails e bhyve na verificação.
- pfSense, OPNsense e TrueNAS bloqueados no preflight (têm atualizador próprio).
- `doas` como alternativa ao `sudo`.
- Scripts remotos sem GNU-ismos (`sed -i`, `date -I`, `df -m`); portas via `ss`, `netstat` ou `sockstat`.
- `atualizem cve` ao vivo também no Alpine e no FreeBSD.
- Correção: a verificação depois do `reiniciar` importava um módulo com nome antigo.
- Testes que rodam os scripts remotos com comandos falsos de FreeBSD.

## 0.1.0 — 2026-12-17

Primeira versão.

- Coleta sem agente por SSH (apt e dnf/yum): pacotes pendentes, segurança, stacks, repositórios com erro.
- CVEs: OSV.dev (consulta dupla, versão instalada × versão nova), updateinfo do dnf, CISA KEV e EPSS; CVSS 3.x calculado.
- Plano em ondas (urgente/crítica → alta → resto) e modos `relatorio`, `criticas` e `tudo`; o pedido na mensagem vence a config.
- Aplicação com preflight bloqueante, `systemd-run`, canário, hipervisor um por vez e verificação antes × depois.
- `atualizem cve`: checagem ao vivo de CVEs específicas; aceita ID, link (NVD, cve.org, trackers, notícias, boletins) ou texto.
- `atualizem relatorio`: relatório de segurança da frota em Markdown (resumo, CVEs graves, situação por servidor, pontos de atenção, próximos passos), por grupo ou host.
- `atualizem reiniciar`: reboot verificado por `boot_id`.
- Especialidades plugáveis: `plesk`, `cpanel`, `proxmox-ve`, `proxmox-backup`, `docker`, `pm2`, `imunify360`; especialidades do usuário em `~/.config/atualizem-tudo/experts/`.
- Config com `~/.ssh/config` e/ou `[[host]]`, grupos, hosts protegidos e `jump`; controle local ou remoto (`instalar-controle`, `proprio`).
- `atualizem descobrir`: candidatos a partir de ssh_config, known_hosts, históricos do shell, Tailscale e NetBird.
- Avisos (ntfy, Discord, Slack, Telegram, webhook) e `atualizem agendar` (timer de vigilância).
- SKILL.md para Claude Code e Codex; referências em português.
