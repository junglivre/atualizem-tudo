# Plesk

## Como atualizar
- Comando: `plesk installer --select-release-latest --upgrade-installed-components`.
  O Plesk lida bem com a troca de release; quem preferir ficar na release atual usa
  `[especialidades.plesk] release = "current"`.
- Roda **depois** dos pacotes do SO. Em onda de CVE (só pacotes) o installer não roda.
- Pode demorar (até ~1h em servidor com muitos componentes); roda em `systemd-run`, não depende do SSH.

## Riscos e pegadinhas
- **CDN do Plesk com arquivo vazio**: erro `Hash Sum mismatch` / arquivo de 0 bytes vindo de um nó ruim
  do CDN (autoinstall.plesk.com). Costuma se resolver sozinho em horas. Se insistir, use
  `atualizem aplicar … --hosts-pin autoinstall.plesk.com=<ip-de-um-nó-bom>` (o pin some ao terminar).
- **Componente que ninguém usa quebrando o installer** (ex.: webmail Horde): remover com
  `plesk installer remove --components <nome>` — só com autorização do dono.
- Repositório do Imunify360 / alt-php junto do Plesk: veja a especialidade `imunify360`.

## Verificação
- `plesk version`, painel em `https://<host>:8443` (302/303 é normal: redireciona para o login),
  sites em 80/443 (o pós-check compara antes/depois).

## Comandos do installer (Plesk Installer 3.8x)
| Para quê | Comando | Mexe em algo? |
|---|---|---|
| Ver se há release nova | `plesk installer --select-product-id plesk --check-updates` | não (1–3 min) |
| Ver o que um update faria | `plesk installer update plesk --dry-run` (`[I]`/`[U]`/`[R]`) | não (1–3 min) |
| Microatualizações da release atual | `plesk installer --select-release-current --upgrade-installed-components` | sim |
| Ir para a última release | `plesk installer --select-release-latest --upgrade-installed-components` | sim |
| Só o painel, sem serviços de terceiros | `plesk installer update plesk --panel-only` | sim |
| Ficar num tier | `--tier stable` (ou `release`, `current`) junto do `--select-release-latest` | — |
| Componente que quebra o installer | `plesk installer remove --components <nome>` | sim (com autorização) |

- `BUSY: Update operation was locked by another update process` = outro installer rodando
  (inclusive o automático do próprio Plesk, ou um `--check-updates`). Espere; não mate o processo.
- As duas checagens rodam `apt-get update` em todos os repositórios (Plesk, Imunify, TuxCare, MariaDB…),
  por isso são lentas. O `atualizem` só as roda em `aplicar --simular`, nunca na coleta.
- Notificação por e-mail do próprio installer: `--notify-email <email>` (opcional).

## Onde acompanhar CVEs
- https://support.plesk.com/ (Security advisories) e notas de release do Plesk Obsidian.
