# Especialidades (experts)

Uma **especialidade** ensina o atualizem-tudo a lidar com uma stack que não é só "pacote do SO":
painel de hospedagem, hipervisor, plataforma, app. São só dois arquivos numa pasta, sem escrever
Python. Assim qualquer pessoa adapta a ferramenta ao próprio ambiente.

```
experts/<nome>/
  expert.toml   o que fazer: detectar, ver versão, checar, simular, atualizar, verificar
  NOTES.md      o que saber: ordem certa, riscos, pegadinhas, onde saem os avisos de segurança
```

| Onde | Para quê |
|---|---|
| `<skill>/experts/` | as que vêm com a skill |
| `~/.config/atualizem-tudo/experts/` | as suas. Uma pasta com o mesmo `nome` **substitui** a da skill |

```bash
atualizem especialidades               # o que existe, o que atualiza, em quantos hosts aparece
atualizem especialidade-nova nginx     # cria ~/.config/atualizem-tudo/experts/nginx/ a partir do modelo
```

Com `[controle] onde = "remoto"`, o `atualizem instalar-controle` também envia as suas especialidades.

## O que vem com a skill

| Especialidade | Tipo | O que faz |
|---|---|---|
| `plesk` | painel | `plesk installer --select-release-{{release}} --upgrade-installed-components` depois do SO; simula com `update --dry-run` |
| `cpanel` | painel | `/usr/local/cpanel/scripts/upcp` depois do SO |
| `proxmox-ve` | hipervisor | força `dist-upgrade`, um nó por vez, com confirmação; o preflight checa quorum, vzdump e zpool |
| `proxmox-backup` | plataforma | força `dist-upgrade`, um por vez |
| `docker` | plataforma | só notas: o upgrade do engine reinicia os containers. Imagens ficam de fora |
| `pm2` | app | só notas: apps que sobem antes das dependências |
| `imunify360` | app | só notas: `dist-upgrade` que remove `alt-php*-fpm` |

O SO em si (apt, dnf/yum) não é especialidade: é o motor. Uma especialidade de "só notas" não roda
nada. Ela existe para a skill ler o `NOTES.md` quando aquela stack aparece na frota.

## expert.toml: referência

Todos os comandos rodam **como root**, em `sh` (POSIX, não bash), **no servidor alvo**, sem
terminal (stdin fechado). Precisam ser não interativos. `atualizar` também precisa ser idempotente:
rodar duas vezes não pode estragar nada.

| Chave | Obrigatória | O que é |
|---|---|---|
| `nome` | sim | minúsculas, números, hífen. É o identificador (e o nome da pasta, por convenção) |
| `descricao` | sim | uma linha |
| `tipo` | sim | `painel`, `hipervisor`, `app` ou `plataforma`. `hipervisor` implica um por vez e confirmação |
| `detectar` | sim | sai com código 0 se a stack existe no host. Roda em toda coleta: precisa ser rápido |
| `versao` | não | a 1ª linha da saída vira a versão no inventário (`atualizem stacks`) |
| `checar` | não | **só leitura e rápido** (roda em toda coleta). Imprime algo = há atualização da stack (até 3 linhas) |
| `simular` | não | **só leitura**, pode ser lento. Roda em `atualizem aplicar … --simular` (ex.: `--dry-run`) |
| `atualizar` | não | o comando que atualiza. Vazio = especialidade "só notas" |
| `verificar` | não | roda depois do `atualizar`. Código diferente de 0 = a atualização falhou |
| `quando` | não | `depois-do-so` (padrão) ou `antes-do-so` |
| `confirmar` | não | `true` = sempre pede confirmação, mesmo no modo `tudo` |
| `um_por_vez` | não | `true` = nunca em paralelo com outros hosts (fica no fim do lote) |
| `upgrade_so` | não | `"completo"` força `dist-upgrade` no host (Proxmox exige) |
| `palavras_cve` | não | termos que a skill usa para buscar CVEs novas na web ("Plesk", "cPanel"…) |
| `timeout_min` | não | tempo máximo do `atualizar`/`simular` (padrão 60) |
| `documentacao` | não | link da documentação oficial de atualização |
| `[opcoes]` | não | valores trocáveis pelo usuário. Nos comandos, `{{opcao}}` vira o valor |

### Opções

```toml
# experts/plesk/expert.toml
atualizar = "plesk installer --select-release-{{release}} --upgrade-installed-components"
[opcoes]
release = "latest"
```

```toml
# config.toml do usuário
[especialidades.plesk]
release = "current"     # troca a opção
[especialidades.cpanel]
ativa = false           # desliga a especialidade
```

Valores de opção só aceitam `A-Z a-z 0-9 _ . , : / = + -`, para que ninguém injete shell pela config.
Use chaves duplas (`{{x}}`): `${VAR}` e `{x}` continuam livres para o shell.

## Como a especialidade entra no fluxo

1. **Coleta**: para cada especialidade, `detectar`. Se existir, a coleta grava a `versao` e as linhas
   do `checar`. A stack aparece em `atualizem stacks` e conta para "em quantos hosts".
2. **Plano**: um host com especialidade `hipervisor`/`um_por_vez` não recebe atualização parcial. Ele
   entra inteiro na onda da pior CVE, um por vez. `upgrade_so = "completo"` vira `dist-upgrade`.
   `confirmar = true` marca o item como CONFIRMAR.
3. **Aplicar**: nas ondas 1 e 2 (só os pacotes das CVEs) as especialidades **não** rodam. Na onda
   geral, o `upgrade.sh` executa as do tipo `antes-do-so`, depois o SO, depois as `depois-do-so`.
   Cada uma roda o `atualizar` e em seguida o `verificar`. Na primeira falha, o host para.
4. **Verificação**: a verificação geral do host (units com falha, portas, HTTP, containers, VMs) vale
   para todas as especialidades.
5. **Skill**: lê o `NOTES.md` das especialidades presentes e busca CVEs com `palavras_cve`.

## Exemplo: Nginx do repositório oficial

```toml
nome = "nginx"
descricao = "Nginx (repositório nginx.org)"
tipo = "app"
detectar = "command -v nginx"
versao = "nginx -v 2>&1 | sed 's|.*/||'"
# o nginx já vem pelo apt/dnf; a especialidade só garante a checagem depois
verificar = "nginx -t"
palavras_cve = ["nginx"]
```

## Exemplo: GitLab Omnibus

```toml
nome = "gitlab"
descricao = "GitLab Omnibus"
tipo = "app"
detectar = "[ -x /opt/gitlab/bin/gitlab-ctl ]"
versao = "cat /opt/gitlab/embedded/service/gitlab-rails/VERSION"
confirmar = true          # migração de banco: sempre com alguém olhando
verificar = "gitlab-ctl status >/dev/null && gitlab-rake gitlab:check SANITIZE=true >/dev/null"
palavras_cve = ["GitLab"]
timeout_min = 120
```

`gitlab-ee`/`gitlab-ce` sobe junto com o apt/dnf. Por isso o exemplo não tem `atualizar`: a
especialidade serve para pedir confirmação, verificar depois e informar a skill.

## Checklist para escrever uma

- [ ] `detectar` rápido e sem efeito colateral (`command -v`, `[ -x … ]`, `[ -r … ]`)
- [ ] `checar` (se houver) rápido. Se leva minutos, ponha em `simular`
- [ ] `atualizar` não interativo (`-y`, `--non-interactive`, `</dev/null`), idempotente, com código de saída honesto
- [ ] `verificar` que pega o defeito real (serviço de pé, config válida), não só "o binário existe"
- [ ] Na dúvida, `confirmar = true`
- [ ] `NOTES.md` com: ordem certa, o que pode quebrar, como saber que deu certo, onde saem os avisos de segurança
- [ ] Testado em **um** host: `atualizem coletar <host>`, `atualizem stacks` e depois `atualizem aplicar … --simular`

Se ficou boa e serve para outras pessoas, mande como contribuição (pull request) para o repositório.
