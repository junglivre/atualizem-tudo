"""Reboot controlado: guarda o estado, reinicia, espera voltar e compara (serviços, portas, containers, VMs)."""
import time

from . import ssh
from .apply import AplicarErro, _check, comparar


def _boot_id(h, porta):
    # Linux: boot_id; FreeBSD: hora do boot (kern.boottime)
    cmd = ("cat /proc/sys/kernel/random/boot_id 2>/dev/null || "
           "sysctl -n kern.boottime | sed 's/.*sec = \\([0-9]*\\).*/\\1/'; uname -r")
    rc, out, _ = ssh.rodar(h, cmd, timeout=20, porta=porta)
    return out.split() if rc == 0 else None


def reiniciar(h, porta, hipervisor=False, permitir_hipervisor=False, log=print, max_min=15):
    if hipervisor and not permitir_hipervisor:
        raise AplicarErro("hipervisor: reboot derruba as VMs/CTs. Só com --hipervisor e janela combinada.")
    antes = _boot_id(h, porta)
    if not antes:
        raise AplicarErro("host não responde antes do reboot")
    pre = _check(h, porta, "post")
    log(f"   {h.nome}: kernel {antes[1]}, reiniciando…")
    ssh.rodar(h, ssh.como_root({}, "systemctl reboot 2>/dev/null || shutdown -r now 2>/dev/null || reboot"), timeout=30, porta=porta)
    time.sleep(40)
    t0 = time.time()
    while time.time() - t0 < max_min * 60:
        depois = _boot_id(h, porta)
        if depois and depois[0] != antes[0]:
            log(f"   {h.nome}: voltou com kernel {depois[1]}; conferindo serviços…")
            time.sleep(30)  # deixa containers/pm2 subirem
            from .apply import verificar
            pos, probs = verificar(h, porta, pre, tentativas=10, espera=20)
            return {"host": h.nome, "status": "ok" if not probs else "falhou-verificacao",
                    "kernel_antes": antes[1], "kernel_depois": depois[1], "detalhe": "; ".join(probs)}
        time.sleep(10)
    raise AplicarErro(f"não voltou em {max_min} min — verifique pelo console do provedor")
