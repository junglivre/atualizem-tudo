# Arquitetura

Python 3.11+ só com a biblioteca padrão (`tomllib`, `sqlite3`, `urllib`, `concurrent.futures`) e
scripts `sh` POSIX enviados pelo SSH. Sem agente, sem daemon e sem banco externo.

```
atualizem-tudo/
├── SKILL.md                 roteiro do agente (Claude Code / Codex)
├── bin/atualizem            lançador (PYTHONPATH = pasta da skill)
├── atualizem/               o motor
│   ├── cli.py               comandos, argparse, saída texto/JSON, repasse ao controle
│   ├── config.py            config TOML → Config/Host (política herdada, ssh_config, grupos)
│   ├── editar.py            adicionar/remover/definir: edita o texto da config preservando comentários
│   ├── ssh.py               ssh BatchMode, como_root (direto ou sudo -n), rodar()
│   ├── collect.py           envia remote/collect.sh, interpreta as linhas TSV
│   ├── db.py                SQLite: hosts, pacotes, stacks, vulns, cache, execucoes
│   ├── cves.py              OSV.dev, CISA KEV, EPSS, CVSS 3.x, prioridade
│   ├── check.py             `atualizem cve`: checagem ao vivo de uma CVE por host
│   ├── plan.py              plano em ondas → plan.json
│   ├── apply.py             preflight → upgrade (systemd-run) → verificação; lote com canário
│   ├── reboot.py            reboot verificado por boot_id
│   ├── report.py            relatório de segurança da frota (Markdown)
│   ├── experts.py           especialidades: carrega experts/*.toml, gera o shell
│   ├── notify.py            ntfy, Discord, Slack, Telegram, webhook
│   ├── control.py           modo remoto: repasse, instalar-controle, agendar (systemd timer)
│   └── discover.py          candidatos (ssh_config, known_hosts, históricos, Tailscale, NetBird)
├── remote/                  rodam NO servidor, como root, via `sh -s`
│   ├── collect.sh           inventário (só leitura)
│   ├── preflight.sh         antes/depois: bloqueios + foto do estado
│   └── upgrade.sh           a atualização em si
├── experts/<nome>/          especialidades embutidas (expert.toml + NOTES.md)
├── references/              documentação que o agente lê sob demanda
└── tests/                   unittest, sem rede e sem servidor
```

## Fluxo de dados

```mermaid
sequenceDiagram
    participant U as você / agente
    participant M as motor (local ou controle)
    participant H as servidor
    participant O as OSV / KEV / EPSS
    U->>M: atualizem coletar
    M->>H: ssh sh -s < collect.sh (+ detecção das especialidades)
    H-->>M: linhas TSV (K S P R A X …)
    M->>M: state.db
    U->>M: atualizem vulns
    M->>O: querybatch (versão atual e versão nova)
    O-->>M: CVEs que somem = corrigidas pela atualização
    M->>M: vulns (prioridade, onda)
    U->>M: atualizem plano / aplicar
    M->>H: preflight.sh (pre) → bloqueios + foto
    M->>H: systemd-run upgrade.sh (+ blocos das especialidades)
    M->>H: preflight.sh (post) → compara com a foto
    M-->>U: ok / bloqueado / falhou-verificacao
```

## Protocolo das linhas (remote → motor)

Uma linha por fato, separada por TAB. O tipo é a primeira coluna:

| Tipo | Colunas | Significado |
|---|---|---|
| `K` | chave, valor | fato do host (`os_id`, `os_name`, `kernel`, `reboot_required`, `repo_falhou`, `svc_restart`…) |
| `S` | nome, versão | stack detectada (`present` quando não há versão) |
| `X` | especialidade, texto | saída do `checar` de uma especialidade (há atualização da stack) |
| `P` | pacote, atual, novo, segurança(0/1), origem | atualização pendente |
| `R` | pacote, pacote-fonte | mapa binário → fonte (consulta ao OSV) |
| `A` | advisory/CVE, severidade, pacote | errata do dnf/yum |
| `B` | motivo | bloqueio (preflight) |
| `W` | aviso | aviso (preflight) |
| `F` / `L` / `H` / `C` / `V` | … | units com falha, portas, HTTP, containers, VMs/CTs (foto do preflight) |
| `END` | | fim. Sem `END`, a coleta é considerada incompleta |

O `upgrade.sh` imprime marcos no log (`AT-START`, `AT-OS`, `AT-STACK <nome> …`, `AT-DONE rc=N`).
O motor acompanha o log até o `AT-DONE`.

## Especialidades no shell

`experts.bloco_coleta()` gera, para cada especialidade, um `if (detectar); then S…; X…; fi`, que
entra no lugar do marcador `# @@ESPECIALIDADES@@` do `collect.sh`. `experts.bloco_atualizar()` faz o
mesmo para os marcadores `# @@ESPECIALIDADES_ANTES@@` e `# @@ESPECIALIDADES_DEPOIS@@` do
`upgrade.sh`, com só as especialidades presentes no host. Os blocos rodam só fora das ondas de CVE
(`AT_STACKS=1` e nenhum pacote específico).

## Estado

`~/.local/state/atualizem-tudo/` (ou `AT_STATE_DIR`):
- `state.db`: SQLite. Hosts e fatos da última coleta, pacotes, stacks, vulns, cache do OSV/KEV/EPSS e
  histórico de execuções.
- `plan.json`: o último plano. `aplicar` recusa plano com mais de 6 horas.
- `reports/`: relatórios Markdown.

O SQLite só é acessado pela thread principal. As threads fazem SSH e devolvem os resultados.
