# Configuração

Arquivo: `~/.config/atualizem-tudo/config.toml`. Para criar: `atualizem configurar`, que copia o
`config.example.toml` comentado.

| Variável de ambiente | Para quê |
|---|---|
| `AT_CONFIG` | caminho de outra config (ex.: uma por cliente) |
| `AT_CONFIG_DIR` | outra pasta de config (também troca a pasta das especialidades do usuário) |
| `AT_STATE_DIR` | outra pasta de estado (`state.db`, `plan.json`, `reports/`). Padrão `~/.local/state/atualizem-tudo/` |

Depois de qualquer mudança: `atualizem hosts` (o que entrou e com qual política) e `atualizem testar`.

Já tem config? `atualizem configurar` não sobrescreve: mostra o que a config tem e as opções do
exemplo que ela ainda não define (útil depois de atualizar a skill). `--forcar` recria do zero e
guarda a antiga como `config.toml.bak-<data>`.

## Sem abrir o arquivo

A CLI edita a config preservando os comentários, valida antes de gravar (se a config resultante
não carregar, o arquivo volta como estava; fica um `config.toml.bak`) e, com controle remoto,
reenvia a config para o servidor de controle.

```bash
atualizem adicionar web01 root@203.0.113.10:2222 --grupo producao --notas "site"
atualizem adicionar erp admin@198.51.100.20 --jump root@bastiao.exemplo.com:22
atualizem adicionar meu-alias              # sem destino: o nome é o alias do ~/.ssh/config
atualizem adicionar web01 203.0.113.11 --substituir
atualizem remover web01
atualizem definir politica.modo criticas
atualizem definir politica.reboot perguntar
atualizem definir controle.remoto ssh://root@controle.exemplo.com:2222
```

`adicionar` já roda o `testar` no host novo (`--sem-testar` para pular).

## Chave SSH dedicada

Em vez de a ferramenta entrar nos servidores com a sua chave pessoal, ela pode ter uma chave só
dela, **a mesma para todos os servidores**. Vantagens: dá para revogar sem mexer no seu acesso,
aparece separada no `authorized_keys` e nos logs de login, e no modo remoto a parte privada nunca
sai do servidor de controle.

```bash
atualizem chave criar      # ed25519 onde o motor roda; grava [ssh] chave na config
atualizem chave instalar   # põe a pública nos servidores usando o acesso atual e testa só com ela
atualizem definir ssh.so_chave true   # quando todos aceitarem: só ela (IdentitiesOnly)
atualizem chave mostrar    # imprime a pública (para colar em painel, cloud-init…)
```

```toml
[ssh]
chave = "~/.config/atualizem-tudo/id_ed25519"
so_chave = false   # enquanto false, a chave do agente/ssh_config continua como reserva
```

Com `jump`, a mesma chave é usada no salto. Servidor novo: `atualizem adicionar …` e depois
`atualizem chave instalar <nome>`.

## Pré-requisitos nos servidores

- SSH **por chave** (o motor usa `BatchMode=yes`: nunca pede senha).
- `root`, ou um usuário com `sudo` ou `doas` sem senha (`NOPASSWD` / `permit nopass`). O `testar`
  mostra se dá para virar root.
- `sh` no servidor (bash, dash, busybox ou o `/bin/sh` do FreeBSD). Sistemas: veja `references/platforms.md`.
- Nada para instalar: os scripts vão pelo SSH (`sh -s`). `needrestart` é opcional, mas recomendado
  (lista os serviços presos na biblioteca antiga).

## 1. `[controle]`: onde o motor roda

```toml
[controle]
onde = "local"                 # ou "remoto"
remoto = "controle"            # alias do ~/.ssh/config, usuario@host ou ssh://usuario@host:porta
proprio = "controle"           # opcional: o nome, na lista de servidores, do próprio servidor de controle
dir = "/opt/atualizem-tudo"    # onde o motor fica no servidor de controle
```

- **local**: roda na máquina onde a skill está. Ela precisa alcançar todos os servidores
  (VPN ligada etc.).
- **remoto**: um servidor que já alcança tudo (VPNs, malhas, rede interna) e pode ficar ligado.
  A skill continua local, mas cada comando é repassado por SSH para lá. Na primeira vez rode
  `atualizem instalar-controle`, que envia o motor, a config e as suas especialidades. Com
  `onde = "remoto"` valem o `~/.ssh/config` e as chaves **do servidor de controle**. O agendamento
  (`atualizem agendar`) cria o timer lá.
- Comandos que sempre rodam local: `configurar`, `descobrir`, `instalar-controle`, `versao`,
  `especialidade-nova`.

## 2. `[politica]`: o padrão de todos

| Chave | Valores | Padrão | O que faz |
|---|---|---|---|
| `modo` | `relatorio` · `criticas` · `tudo` | `relatorio` | o que roda sem perguntar. O modo pedido na mensagem vence este |
| `upgrade` | `seguro` · `completo` | `seguro` | `apt upgrade` / `dist-upgrade`. Remoção de pacote **sempre** bloqueia |
| `reboot` | `nunca` · `perguntar` · `auto` | `nunca` | o reboot é sempre um passo separado (`atualizem reiniciar`) |
| `servicos` | `listar` · `reiniciar` | `listar` | serviços que continuam usando a biblioteca antiga (needrestart) |
| `stacks` | `true` · `false` | `true` | roda as especialidades (Plesk, cPanel…) na onda geral |
| `hipervisor` | `confirmar` · `auto` | `confirmar` | Proxmox: sempre um nó por vez. `auto` dispensa a confirmação |
| `protegido` | `true` · `false` | `false` | nunca roda sozinho: só com o host nomeado e confirmado |
| `paralelo` | número | `4` | quantos hosts ao mesmo tempo. O 1º de cada lote vai sozinho (canário) |

Qualquer chave da política (menos `paralelo`) pode ser sobrescrita no grupo e no host.
A ordem é: host > grupo > `[politica]`.

### Os três modos

| | Onda 1 (urgente/crítica) | Onda 2 (alta) | Onda 3 (resto + especialidades) |
|---|---|---|---|
| `relatorio` | pergunta | pergunta | pergunta |
| `criticas` | **aplica** | **aplica** | pergunta |
| `tudo` | **aplica** | **aplica** | **aplica** |

Hipervisor (sem `hipervisor = "auto"`), host `protegido` e especialidade com `confirmar = true`
sempre perguntam.

## `[cve]`

```toml
[cve]
dias_noticias = 14   # janela da busca na web por CVEs novas das stacks da frota (feita pela skill)
epss_alto = 0.10     # EPSS ≥ 10% (probabilidade de exploração em 30 dias) sobe a CVE para "alta"
cache_horas = 12     # cache do catálogo CISA KEV e dos registros do OSV
```

## 3. Servidores

As duas formas podem ser usadas juntas. Se um nome aparece nas duas, vale o `[[host]]`.

### Forma 1: `[ssh_config]`

```toml
[ssh_config]
usar = true
incluir = ["*"]                          # globs sobre o nome do Host
excluir = ["github.com", "gitlab.com", "bitbucket.org", "*-old"]
# arquivo = "~/.ssh/config"              # segue os Include
```

Cada `Host` concreto (sem `*` nem `?`) vira um servidor. Porta, usuário, chave e ProxyJump continuam
no ssh_config: se `ssh web01` funciona, o atualizem-tudo também funciona.
`atualizem hosts --resolver` mostra o destino real de cada um (`ssh -G`).

### Forma 2: `[[host]]`

```toml
[[host]]
nome = "web01"                 # obrigatório; é como ele aparece em tudo
endereco = "203.0.113.10"      # IP ou DNS. Sem endereco, o nome é usado como destino (alias do ssh_config)
porta = 22                     # ou portas = [22, 2222]: tenta em ordem e lembra a que funcionou
usuario = "root"
jump = "bastiao"               # ProxyJump: alias, ou usuario@host:porta
grupo = "producao"             # força o grupo (senão vale o primeiro [[grupo]] cujo glob casar)
timeout = 240                  # segundos máximos da coleta neste host
refresh = true                 # apt-get update / dnf makecache na coleta (padrão true)
notas = "ERP do financeiro"    # livre; aparece em `atualizem hosts`
# desativado = "em manutenção até 20/01"   # fica fora de tudo, com o motivo
# qualquer chave da [politica]: modo, reboot, upgrade, protegido…

[[host]]
nome = "este-servidor"
local = true                   # a própria máquina de controle, sem SSH
```

### Descobrir candidatos

`atualizem descobrir` não conecta em nada. Ele lista candidatos a partir de:
`~/.ssh/config`, `known_hosts` (os não criptografados), o histórico de ssh/mosh no bash, zsh e
fish, os peers Linux do `tailscale status` e o `netbird status`. A skill mostra os candidatos e o
usuário escolhe.

## 4. `[[grupo]]`

```toml
[[grupo]]
nome = "producao"
hosts = ["web*", "db*"]        # globs sobre o nome
modo = "relatorio"
reboot = "perguntar"

[[grupo]]
nome = "lab"
hosts = ["lab-*"]
modo = "tudo"
upgrade = "completo"
reboot = "auto"
```

Vale o primeiro grupo que casar, então ponha os mais específicos antes. Filtre nos comandos com
`--grupo producao`.

## 5. `[especialidades.<nome>]`

Opções e liga/desliga das especialidades. Veja `references/experts.md`.

```toml
[especialidades.plesk]
release = "current"
[especialidades.cpanel]
ativa = false
```

## 6. `[avisos]`

Usados pelo `atualizem vigiar` (timer) e pelo `atualizem avisar-teste`. Todos são opcionais. Qualquer
valor pode vir de `"env:VARIAVEL"`, para não deixar segredo no arquivo. A variável é procurada no
ambiente e depois em `~/.config/atualizem-tudo/segredos.env` (linhas `NOME=valor`, chmod 600) **onde
o motor roda** (no servidor de controle, se `remoto`). O arquivo é o que funciona no timer do systemd.

```toml
[avisos]
ntfy = "https://ntfy.sh/meu-topico-dificil-de-adivinhar"
discord = "env:AT_DISCORD_URL"
slack = "https://hooks.slack.com/services/…"
webhook = "https://meu.servico/endpoint"          # POST JSON {"titulo": …, "texto": …}
telegram = { token = "env:AT_TELEGRAM_TOKEN", chat_id = "123456" }
```

O aviso só sai quando aparece CVE urgente ou crítica **nova** (que ainda não foi avisada). Uma CVE
em vários servidores vira um item só, com as exploradas de fato (KEV) primeiro:

```
🚨 atualizem-tudo: 1 CVE(s) grave(s) nova(s) em 2 servidor(es)

CVE-2024-6387 — URGENTE (KEV: explorada de fato) · CVSS 8.1 · EPSS 99%
A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd)…
pacote: openssh-server (+1) 1:9.6p1-3ubuntu13 → 1:9.6p1-3ubuntu13.4
✅ tem atualização                (ou: ⚠️ SEM CORREÇÃO no repositório — precisa de mitigação)
servidores (2): web-12, db-01

Corrigir: peça "atualizem tudo, só as críticas" ou rode `atualizem aplicar --onda 1`.
```

`atualizem avisar-teste` manda uma mensagem nesse formato com as CVEs graves atuais
(`--so-mostrar` só imprime).

**Telegram, passo a passo**

1. No Telegram, fale com o @BotFather, `/newbot`, e guarde o token.
2. Grave o token onde o motor roda, sem passar por chat nem histórico:
   `read -rs T && echo "AT_TELEGRAM_TOKEN=$T" >> ~/.config/atualizem-tudo/segredos.env && chmod 600 ~/.config/atualizem-tudo/segredos.env`
3. Mande `/start` para o bot (ou adicione-o a um grupo e mande uma mensagem lá).
4. `atualizem definir avisos.telegram.token env:AT_TELEGRAM_TOKEN`
5. `atualizem telegram-chats` mostra o `chat_id`; depois `atualizem definir avisos.telegram.chat_id <id>`.
6. `atualizem avisar-teste`.

`atualizem agendar --quando "*-*-* 06:00"` cria um timer systemd que coleta, analisa e avisa quando
aparece CVE urgente/crítica **nova**. Com `--aplicar`, também aplica o que o modo de cada host
permite, sem passar pela skill. Use só se a política estiver bem ajustada.

## Receitas de acesso

| Situação | Como declarar |
|---|---|
| Tudo no `~/.ssh/config` | `[ssh_config] usar = true` |
| Servidores atrás de um bastion | `jump = "bastiao"` no host ou grupo, ou `ProxyJump` no ssh_config |
| Tailscale / NetBird / WireGuard / ZeroTier | `endereco` = IP da malha (100.x, etc.). Rode a partir de uma máquina que está na malha |
| OpenVPN que só sobe na sua máquina | `onde = "local"` e a VPN ligada. O `testar` mostra quem ficou inacessível |
| Várias redes que só um servidor alcança | `onde = "remoto"` com esse servidor como controle |
| SSH em porta alternativa ou mudando | `portas = [22, 2222]` |
| Sem root, com sudo | `usuario = "deploy"` + `deploy ALL=(ALL) NOPASSWD: ALL` (ou restrito a apt/dnf/systemctl/sh) |
| Uma config por cliente | `AT_CONFIG=~/.config/atualizem-tudo/cliente-x.toml atualizem …` (e `AT_STATE_DIR` separado) |
| A própria máquina | `[[host]] nome = "local"` e `local = true` |
