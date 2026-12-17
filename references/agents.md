# Usando com agentes

O `SKILL.md` é o roteiro, e o motor (`bin/atualizem`) é um CLI comum. Qualquer agente que lê
Markdown e roda comandos consegue usar.

## Claude Code

```bash
git clone https://github.com/junglivre/atualizem-tudo ~/.claude/skills/atualizem-tudo
```

A skill é carregada sozinha quando o pedido combina com a descrição ("atualiza os servidores",
"saiu CVE…"). Também dá para chamar direto com `/atualizem-tudo`.

Dicas:
- Busca de CVEs novas (`WebSearch`/`WebFetch`): permita esses tools para a skill trazer notícias.
- Comandos longos (coleta da frota inteira) rodam em segundo plano. O agente acompanha.
- Para evitar pedido de permissão a cada comando, libere `Bash(atualizem:*)` e
  `Bash(~/.claude/skills/atualizem-tudo/bin/atualizem:*)` nas permissões.

## Codex

```bash
git clone https://github.com/junglivre/atualizem-tudo ~/.codex/skills/atualizem-tudo
```

O Codex lê o `SKILL.md` pelo frontmatter (`name`, `description`). O fluxo é o mesmo.

## Outros agentes (OpenCode, Gemini CLI, Cursor, Aider…)

Clone em qualquer lugar e peça ao agente:

> Leia `<pasta>/SKILL.md` e siga o roteiro para atualizar meus servidores.

Ou ponha uma linha no arquivo de instruções do agente (`AGENTS.md`, `GEMINI.md`, `.cursorrules`):

```markdown
Para atualizar servidores, ver CVEs da frota ou reagir a uma CVE: leia e siga ~/src/atualizem-tudo/SKILL.md
```

## Sem agente

Tudo funciona pelo CLI. A busca de notícias na web é a única parte que depende do agente.

```bash
atualizem coletar && atualizem vulns && atualizem plano --modo criticas
atualizem aplicar --onda 1,2
```

Para automação (cron, CI, n8n), use `--json` e o `atualizem vigiar`, que coleta, analisa e avisa
CVE crítica nova.

## Saída para máquinas

| Comando | `--json` devolve |
|---|---|
| `coletar` | `[{host, ok, so, updates, seguranca, repo_falhou, erro}]` |
| `vulns` | `[{host, cve, prioridade, cvss, epss, kev, pacotes, resumo, score, sev_distro}]` |
| `cve` | `[{cve, cvss, epss, kev, resumo, hosts: [{host, status, detalhe}]}]`. Com link ou texto que gerou avisos: `{cves: […], avisos: […]}` |
| `relatorio` | `{gerado_em, hosts: […], cves: […], execucoes: […], markdown, arquivo}` |
| `plano` | `{criado_em, modo_pedido, itens: [{host, onda, acao, pacotes, auto, motivo, cves…}]}` |
| `aplicar` | `[{host, onda, status, detalhe, reboot, servicos_antigos, log}]` |
| `stacks` | `[{host, nome, versao, especialidade, atualizacao}]` |
| `especialidades` | `[{nome, tipo, atualiza, confirmar, opcoes, notas, palavras_cve, hosts}]` |

Os status do `aplicar` são `simulado`, `bloqueado`, `ok`, `falhou-verificacao` e `erro`. Só `ok` é
sucesso.
