# Contribuindo

Valeu por querer ajudar! O jeito mais útil de contribuir é **ensinar uma stack nova**: cada
ambiente tem a sua (GitLab, Zimbra, Nextcloud, Zabbix, Mailcow, ISPConfig, aaPanel, CyberPanel,
HestiaCP, Kubernetes…), e quem convive com ela sabe as pegadinhas.

## Uma especialidade nova (o PR mais fácil)

1. `atualizem especialidade-nova <nome>` cria o esqueleto em `~/.config/atualizem-tudo/experts/<nome>/`.
2. Preencha o `expert.toml` e o `NOTES.md` seguindo [references/experts.md](references/experts.md).
3. Teste em **um** servidor seu: `atualizem coletar <host>`, `atualizem stacks`,
   `atualizem aplicar … --simular`.
4. Copie a pasta para `experts/<nome>/` no repositório e abra o PR, contando:
   - em que versões/SO você testou;
   - o que o `NOTES.md` cobre (o que já te mordeu);
   - se `atualizar` foi rodado de verdade ou só simulado.

Especialidade "só notas" (sem `atualizar`) também é bem-vinda: o conhecimento já ajuda a skill a
tomar decisões melhores.

## Código

Leia o [AGENTS.md](AGENTS.md): regras, onde mexer e checklist. Em resumo:
- Python só com biblioteca padrão; shell POSIX nos scripts remotos;
- nada de stack específica no código: vira especialidade;
- testes passando (`python3 -m unittest discover -s tests`);
- textos ao usuário em português;
- commits no padrão [Conventional Commits](https://www.conventionalcommits.org/pt-br/) (`feat(experts): …`, `fix(cli): …`).

## Bugs

Abra uma issue com:
- comando e saída (com `--json` se der), **sem** IPs, hostnames ou dados de clientes;
- SO do servidor e do controle, versão (`atualizem versao`);
- o trecho relevante do `/var/log/atualizem-*.log`, se foi na aplicação.

## Segurança

Achou algo que permite executar comando indevido (injeção via config, especialidade ou saída de
servidor)? Não abra issue pública: use o
[aviso privado de vulnerabilidade](https://github.com/junglivre/atualizem-tudo/security/advisories/new)
do GitHub.
