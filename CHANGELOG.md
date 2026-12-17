# Changelog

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
