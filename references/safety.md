# Segurança da operação

O objetivo é fechar vulnerabilidades **sem derrubar nada**. O que o motor garante:

## Antes (preflight, em cada host)

Bloqueia o host (não atualiza) se houver qualquer um destes:
- a atualização **removeria pacotes**, mesmo com `upgrade = "completo"`
- `dpkg --audit` com pendências, ou apt/dpkg em uso (lock)
- pouco espaço em `/` ou `/boot`
- Proxmox: cluster sem quorum, `vzdump` (backup) rodando, zpool fora de ONLINE

E fotografa o estado: units com falha, portas escutando, códigos HTTP locais, containers e VMs/CTs
rodando.

## Durante

- A atualização roda **no próprio servidor** via `systemd-run` (ou `nohup`), com log em
  `/var/log/atualizem-*.log`. Se o SSH cair, ela continua; o motor reconecta e acompanha.
- **Canário**: o primeiro host de cada lote vai sozinho. Se falhar, o lote para.
- Hipervisores vão no fim, **um por vez**.
- Ondas 1 e 2 atualizam **só** os pacotes que corrigem as CVEs (`apt-get install --only-upgrade`
  e `dnf upgrade <pacotes>`). Isso reduz o risco quando a urgência é alta.
- `DEBIAN_FRONTEND=noninteractive` com `--force-confdef --force-confold`: mantém a sua configuração.

## Depois (verificação)

Compara com a foto do antes e acusa só o que é **novo**:
- units que passaram a falhar (`session-*.scope` é ignorado)
- portas que sumiram
- endpoint HTTP local que piorou
- containers ou VMs/CTs que estavam rodando e pararam

Também informa reboot pendente e os serviços ainda presos na biblioteca antiga (needrestart).

## O que o motor nunca faz

| Nunca | Por quê |
|---|---|
| Snapshot de VM/CT "para rollback" | snapshot cresce a cada escrita; esquecido, enche o disco do hipervisor dias depois. O retorno é o backup |
| Reboot automático fora da política | reboot derruba serviço e VMs; é sempre o comando `reiniciar`, separado |
| Desfazer sozinho | downgrade automático costuma causar mais estrago que a falha original |
| Contornar bloqueio do preflight | se ia remover pacote, alguém precisa olhar |
| Guardar ou imprimir segredo | a config aceita `env:VARIAVEL` |

## Reboot

`atualizem reiniciar <host>` guarda o `boot_id`, reinicia, espera voltar, confere que o `boot_id`
mudou e roda a mesma verificação. Hipervisor só com `--hipervisor`, um por vez. Antes, migre ou
avise, porque as VMs reiniciam junto.

## Se algo deu errado

1. `atualizem relatorio` e o log no alvo (`/var/log/atualizem-*.log`).
2. Corrija o que quebrou (serviço, container), sem desfazer a atualização inteira.
3. Se precisar voltar: use o backup do host ou da VM.
