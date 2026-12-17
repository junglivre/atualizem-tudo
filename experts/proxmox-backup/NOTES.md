# Proxmox Backup Server

## Como atualizar
- `dist-upgrade` (forçado pela especialidade). Atualize **depois** dos PVEs que fazem backup nele,
  e fora da janela de backup: um backup em andamento cai quando o `proxmox-backup-proxy` reinicia.
- Confira tarefas ativas: `proxmox-backup-manager task list --all` (ou a GUI em 8007).

## Retenção e espaço
- A retenção de verdade está nos **prune jobs** do datastore (`/etc/proxmox-backup/prune.cfg`) e o espaço
  só volta depois do **garbage collection** (`gc-schedule` no datastore.cfg).

## Verificação
- `proxmox-backup-manager versions`, API em 8007.
