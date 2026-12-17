# Proxmox VE

## Como atualizar
- **Sempre `dist-upgrade`/`full-upgrade`**: a própria Proxmox avisa que `apt upgrade` pode deixar o nó
  inconsistente. A especialidade força `upgrade_so = "completo"` neste host.
- **Um nó por vez**, com confirmação (a política `hipervisor = "auto"` libera, por sua conta).
- O preflight bloqueia: cluster sem quorum, backup (`vzdump`) rodando, zpool fora de ONLINE.
- Atualizar **não** reinicia as VMs. O kernel novo só entra com reboot, que derruba as VMs/CTs
  (as com `onboot: 1` voltam sozinhas). Reboot de hipervisor só com janela combinada
  (`atualizem reiniciar <nó> --hipervisor`). Em cluster, migre as VMs antes.

## NUNCA
- **Não criar snapshot de VM/CT "por segurança" antes do patch.** Snapshot (ZFS/LVM-thin) cresce a cada
  escrita da VM e já encheu disco de hipervisor em produção dias depois. O ponto de retorno é o backup
  (PBS/vzdump) que já existe — confirme que ele é recente.

## Riscos e pegadinhas
- Ferramentas que aplicam patches na GUI (pve-manager) podem falhar no reload do `pveproxy` logo após o
  upgrade e se reverterem sozinhas; reaplique depois, com calma.
- Pool ZFS quase cheio (>90%): o ZFS reserva ~3% ("slop"); com 0B livres nem apagar funciona. Liberar
  espaço temporariamente: `echo 6 > /sys/module/zfs/parameters/spa_slop_shift` (volta a 5 depois).
- `prune-backups keep-all=1` no storage.cfg do PVE não é a retenção do PBS — confira os prune jobs do PBS.

## Verificação
- `pveversion`, GUI em 8006, VMs/CTs que estavam rodando continuam rodando (o pós-check compara).

## Onde acompanhar CVEs
- https://forum.proxmox.com/ (Security advisories) e o tracker do Debian (base do PVE).
