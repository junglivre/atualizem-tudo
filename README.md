<p align="center">
  <img src="assets/banner.svg" alt="ATUALIZEM TUDO! A responsabilidade é toda sua!" width="100%">
</p>

<p align="center">
  <b>CVE primeiro, depois o resto. Sem quebrar nada.</b><br>
  Skill para Claude Code e Codex e um CLI que funciona sozinho: mantém uma frota de servidores Linux e FreeBSD atualizada por SSH.
</p>

<p align="center">
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white">
  <img alt="sem dependências" src="https://img.shields.io/badge/depend%C3%AAncias-zero-2ea44f">
  <img alt="sem agente" src="https://img.shields.io/badge/agente-nenhum%20(SSH)-555">
  <img alt="Claude Code skill" src="https://img.shields.io/badge/Claude%20Code-skill-D97757">
  <img alt="Codex skill" src="https://img.shields.io/badge/Codex-skill-111">
  <img alt="Licença MIT" src="https://img.shields.io/badge/licen%C3%A7a-MIT-blue">
  <a href="https://github.com/junglivre/atualizem-tudo/actions/workflows/tests.yml"><img alt="testes" src="https://github.com/junglivre/atualizem-tudo/actions/workflows/tests.yml/badge.svg"></a>
</p>

---

Todo grupo de TI conhece o meme: sai uma CVE crítica e alguém grita **"ATUALIZEM TUDO!"**.
Daí em diante a responsabilidade é sua: lembrar de todos os servidores, descobrir quais estão
vulneráveis, atualizar sem derrubar produção e não esquecer do Plesk, do cPanel e do Proxmox.

O **atualizem-tudo** faz isso de um jeito previsível:

- 🔎 **Descobre o que cada atualização corrige.** Cruza os pacotes pendentes com o [OSV.dev](https://osv.dev)
  e com o updateinfo do dnf, o catálogo de **exploradas de fato** da CISA ([KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog))
  e a probabilidade de exploração ([EPSS](https://www.first.org/epss/)).
- 📰 **Lê as notícias pela sua frota.** A skill busca CVEs recentes das stacks que você roda
  (Plesk, cPanel, Proxmox…) e diz quais servidores elas afetam.
- 🌊 **Atualiza em ondas.** Primeiro só os pacotes que fecham CVE urgente ou crítica, depois as altas,
  por último o resto, incluindo painéis e hipervisores.
- 🛡️ **Não quebra nada.** Bloqueia se a atualização fosse remover pacote ou se faltasse disco, e
  também com lock, cluster sem quorum ou backup rodando. Executa no servidor, então sobrevive à queda
  do SSH. Vai primeiro num canário e verifica serviços, portas, HTTP, containers e VMs.
  **Nunca** faz snapshot e **nunca** reinicia de surpresa.
- 🧩 **Aprende stacks novas.** Cada stack é uma pasta com um TOML e um Markdown, sem Python.

## Como funciona

```mermaid
flowchart LR
    A["🗣️ você<br/>'atualizem tudo!'<br/>'saiu CVE no OpenSSH'"] --> B[coletar<br/>SSH, sem agente]
    B --> C[vulns<br/>OSV · updateinfo<br/>KEV · EPSS]
    N[📰 notícias<br/>das stacks da frota] --> P
    C --> P[plano em ondas]
    P --> W1[onda 1<br/>urgente/crítica]
    W1 --> W2[onda 2<br/>alta]
    W2 --> W3[onda 3<br/>resto + Plesk/cPanel/PVE]
    W1 & W2 & W3 --> V{verificação<br/>serviços · portas<br/>HTTP · containers · VMs}
    V -->|ok| R[relatório + avisos]
    V -->|mudou algo| S[⛔ para e mostra]
```

Cada host passa por: **preflight** (bloqueia se houver risco) → **atualização** via `systemd-run`
no próprio servidor → **verificação** (compara com o antes). O primeiro host de cada lote vai sozinho.
Hipervisores vão no fim, um por vez.

## Instalar

Requisitos: **Python 3.11+** onde o motor roda e **SSH por chave** (root, ou sudo/doas sem senha)
nos servidores. Nos servidores não se instala nada: basta `sh`.

### Em uma frase

Cole no Claude Code (ou no Codex):

```text
Instale a skill de https://github.com/junglivre/atualizem-tudo e configure-a
```

O agente clona na pasta de skills, confere o Python e segue o roteiro de configuração do
[SKILL.md](SKILL.md):
1. pergunta se o motor roda **nesta máquina** ou num **servidor de controle** que alcança todos os servidores;
2. lê `~/.ssh/config`, `known_hosts`, o histórico do shell, o Tailscale e o NetBird e mostra os candidatos (sem conectar em nada);
3. monta a config com você: modo, reboot, grupos, hosts protegidos;
4. testa o acesso a cada servidor.

### Na mão

```bash
git clone https://github.com/junglivre/atualizem-tudo ~/.claude/skills/atualizem-tudo
```

Depois, no Claude Code: **"configura o atualizem-tudo"**.

<details>
<summary><b>Codex, outros agentes e uso sem agente</b></summary>

```bash
# Codex
git clone https://github.com/junglivre/atualizem-tudo ~/.codex/skills/atualizem-tudo

# Os dois usando o mesmo clone
git clone https://github.com/junglivre/atualizem-tudo ~/src/atualizem-tudo
ln -s ~/src/atualizem-tudo ~/.claude/skills/atualizem-tudo
ln -s ~/src/atualizem-tudo ~/.codex/skills/atualizem-tudo

# O CLI no PATH
ln -s ~/src/atualizem-tudo/bin/atualizem ~/.local/bin/atualizem
```

Outros agentes (OpenCode, Gemini CLI, Cursor…): mande o agente ler o `SKILL.md`.
Veja [references/agents.md](references/agents.md).
</details>

Para atualizar a skill: `git -C ~/.claude/skills/atualizem-tudo pull` (e `atualizem instalar-controle`
se o motor roda num servidor de controle). A sua config fica: `atualizem configurar` com config
existente só **revisa** e mostra as opções novas que ainda não estão nela. Ou peça ao agente:
"atualiza a skill e me mostra o que tem de novo para configurar".

## Usar

| Você diz | O que acontece |
|---|---|
| **"atualizem tudo!"** ou `/atualizem-tudo` | coleta, CVEs, notícias, plano em ondas, aplica o que a config permite |
| "o que tem de crítico na frota?" | só relatório, nada é aplicado |
| "só as críticas, agora" | ondas 1 e 2 |
| "saiu CVE no OpenSSH, tô exposto?" | checa a CVE host a host e prioriza a correção |
| *cola um link* (NVD, notícia, boletim da distro) | tira as CVEs do link e checa cada servidor |
| "gera o relatório de segurança do cliente X" | relatório em Markdown: resumo, CVEs graves, situação por servidor, próximos passos |
| "reinicia o web01" | reboot verificado (boot novo, serviços de volta) |
| "ensina o atualizem a atualizar o GitLab" | cria uma especialidade nova |
| "adiciona o servidor 203.0.113.10 porta 2222 no grupo cliente-x" | cadastra na config e testa o acesso |

O modo pedido na mensagem vence a config. Sem pedido explícito, vale a config:

| Modo | Onda 1 (urgente/crítica) | Onda 2 (alta) | Onda 3 (resto) |
|---|:---:|:---:|:---:|
| `relatorio` | pergunta | pergunta | pergunta |
| `criticas` | ✅ | ✅ | pergunta |
| `tudo` | ✅ | ✅ | ✅ |

Hipervisor, host `protegido` e especialidade marcada com `confirmar` **sempre** perguntam.

### Exemplo

```text
$ atualizem vulns --min critica
## web-12  urgente=2  critica=183  alta=527
  urgente  CVE-2026-52910  KEV CVSS 6.4 EPSS 1%  [kernel-core]  Linux Kernel BPF Reuseport Race Condition
  critica  CVE-2026-98432  CVSS 9.8 EPSS 87%     [kernel-core]
  …

$ atualizem plano --modo criticas
== Onda 1: CVEs urgentes/críticas — 2 host(s)
  [AUTO     ] web-07: 1 pacote(s): libtiff6
      critica  CVE-2026-52490 CVSS 9.8  tiff - security update
  [AUTO     ] lab-02: 5 pacote(s): linux-image-amd64 … [kernel: só protege após reboot]
== Onda 2: CVEs altas — 15 host(s)
  [CONFIRMAR] pve-01: dist-upgrade (11 pendentes) [hipervisor: confirmar (um nó por vez)]
  …
```

### Sem agente

```bash
atualizem configurar                 # cria ~/.config/atualizem-tudo/config.toml comentada
atualizem testar                     # SSH + root em todos
atualizem coletar && atualizem vulns
atualizem cve CVE-2024-6387          # quem está vulnerável a essa CVE?
atualizem cve https://www.debian.org/security/2024/dsa-5724   # ou um link
atualizem plano --modo criticas
atualizem aplicar --onda 1 --simular # só o preflight
atualizem aplicar --onda 1
atualizem reiniciar web01
atualizem relatorio --grupo producao --saida relatorio.md
```

Quase todos os comandos aceitam `--json`. A lista completa está em `atualizem --help`.

## Configurar

A config é **um arquivo TOML comentado** ([config.example.toml](config.example.toml)):

```toml
[controle]
onde = "remoto"                       # "local", ou um servidor que alcança tudo
remoto = "ssh://root@controle:2222"
proprio = "controle"                  # o controle também está na lista? Lá ele roda local

[politica]
modo = "criticas"                     # relatorio | criticas | tudo
reboot = "perguntar"                  # nunca | perguntar | auto

[ssh_config]                          # forma 1: cada Host do ~/.ssh/config vira um servidor
usar = true
excluir = ["github.com"]

[[host]]                              # forma 2: declaração explícita
nome = "erp"
endereco = "100.64.0.12"              # IP do Tailscale, NetBird, WireGuard…
jump = "root@bastiao.exemplo.com:22"  # atrás de um bastion ou dentro de um hipervisor

[[grupo]]
nome = "producao"
hosts = ["web*", "db*"]
modo = "relatorio"
protegido = true
```

Sem abrir o arquivo:

```bash
atualizem adicionar web01 root@203.0.113.10:2222 --grupo producao   # já testa o acesso
atualizem remover web01
atualizem definir politica.reboot perguntar
atualizem chave criar && atualizem chave instalar   # chave SSH só da ferramenta (opcional)
```

O jeito de chegar em cada servidor fica com você: ssh_config, Tailscale, NetBird, WireGuard,
OpenVPN, bastion, porta alternativa ou sudo. As receitas estão em
[references/configuration.md](references/configuration.md#receitas-de-acesso).

### Controle local ou remoto

```mermaid
flowchart LR
    subgraph voce[seu PC]
      SK[Claude Code + skill]
    end
    subgraph ctl[servidor de controle]
      M[motor + estado<br/>+ timer de vigilância]
    end
    SK -- "onde = local" --> F[(frota)]
    SK -- "onde = remoto<br/>(comandos repassados por SSH)" --> M --> F
```

Com `onde = "remoto"`, a skill continua no seu PC, mas cada comando roda no servidor de controle.
Ele é quem tem as VPNs, quem guarda o estado e quem roda o agendamento.
`atualizem instalar-controle` envia o motor, a config e as suas especialidades.

## Especialidades

O SO (apt, dnf/yum) fica com o motor. Para as outras stacks existem **especialidades**:

| Especialidade | O que ela sabe |
|---|---|
| `plesk` | `plesk installer --select-release-latest --upgrade-installed-components` depois do SO, simulação com `--dry-run`, CDN com nó ruim |
| `cpanel` | `upcp` depois do SO, quebra de dependência no EA4 |
| `proxmox-ve` | dist-upgrade obrigatório, um nó por vez, quorum, vzdump, ZFS cheio, **nunca snapshot** |
| `proxmox-backup` | dist-upgrade, fora da janela de backup, prune e GC |
| `docker` | o upgrade do engine reinicia os containers; imagens ficam de fora |
| `pm2` | apps que sobem antes do banco e ficam "online" quebrados |
| `imunify360` | dist-upgrade que removeria os `alt-php*-fpm` |

Uma especialidade é uma pasta com `expert.toml` (o que fazer) e `NOTES.md` (o que a skill precisa saber):

```toml
# ~/.config/atualizem-tudo/experts/gitlab/expert.toml
nome = "gitlab"
descricao = "GitLab Omnibus"
tipo = "app"
detectar = "[ -x /opt/gitlab/bin/gitlab-ctl ]"
versao = "cat /opt/gitlab/embedded/service/gitlab-rails/VERSION"
verificar = "gitlab-ctl status >/dev/null"
confirmar = true
palavras_cve = ["GitLab"]
```

```bash
atualizem especialidades              # o que existe e em quantos hosts aparece
atualizem especialidade-nova gitlab   # cria a partir do modelo
```

A referência completa está em [references/experts.md](references/experts.md). Se a sua ficou boa, **mande um PR**.

## Vigiar e avisar

```bash
atualizem agendar --quando "*-*-* 06:00"
```

Cria um timer systemd que coleta, analisa e avisa quando aparece **CVE urgente ou crítica nova**,
por ntfy, Discord, Slack, Telegram ou webhook. Com `--aplicar`, também aplica o que a política de
cada host permite.

## Segurança

| Sempre | Nunca |
|---|---|
| preflight que bloqueia em risco | snapshot de VM "para rollback" (enche o disco do hipervisor) |
| execução no servidor (`systemd-run`) | reboot fora da política |
| canário, hipervisor um por vez | desfazer sozinho |
| verificação antes/depois | contornar o bloqueio por remoção de pacote |
| segredo vindo de `env:VARIAVEL` | imprimir token ou senha |

Os detalhes estão em [references/safety.md](references/safety.md).

## Sistemas suportados

| Sistema | Pacotes | CVEs | Base / kernel |
|---|---|---|---|
| Debian, Ubuntu, Proxmox VE/PBS | apt | OSV.dev | reboot pendente |
| RHEL, Alma, Rocky, Oracle, Fedora | dnf / yum | errata (updateinfo) | needs-restarting |
| **Alpine** | apk | OSV.dev | kernel novo pendente |
| **FreeBSD** 14 e 15 (e derivados com `pkg`) | pkg | `pkg audit` (VuXML) | pkgbase ou `freebsd-update` |

Também cobre Plesk, cPanel/WHM, Proxmox e Docker Engine pelas especialidades. pfSense, OPNsense e
TrueNAS são bloqueados: use o atualizador deles. Os detalhes de cada sistema estão em
[references/platforms.md](references/platforms.md).

Ainda não: OpenBSD, NetBSD, Arch, SUSE, Windows, CVEs dentro de imagens de container, firmware.

## Documentação

| | |
|---|---|
| [SKILL.md](SKILL.md) | o roteiro que o agente segue |
| [references/configuration.md](references/configuration.md) | todas as chaves da config e receitas de acesso |
| [references/experts.md](references/experts.md) | como escrever uma especialidade |
| [references/cve-sources.md](references/cve-sources.md) | de onde vêm as CVEs e como a prioridade é calculada |
| [references/safety.md](references/safety.md) | preflight, verificação e o que nunca acontece |
| [references/platforms.md](references/platforms.md) | como cada sistema é tratado (apt, dnf, apk, pkg) |
| [references/agents.md](references/agents.md) | Claude Code, Codex e outros agentes |
| [references/architecture.md](references/architecture.md) | como o motor é organizado |
| [AGENTS.md](AGENTS.md) | para agentes (e pessoas) que vão mexer no código |
| [CONTRIBUTING.md](CONTRIBUTING.md) | como contribuir |

## Créditos

- [jung](https://jung.moe)
- Rodrigo Meireles (Solustic Tecnologia MSSP)
- Erick Andrade (Visão Datacenter)
- Cleber Alves (CloudBSD)

E todo mundo dos grupos de ISP, especialmente os **Codafofos**! 💙😝

## Licença

[MIT](LICENSE). Use por sua conta e risco. Como diz o meme, a responsabilidade é toda sua. 🫡
