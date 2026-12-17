"""Onde o motor roda: na máquina local ou num servidor de controle remoto.

[controle] onde = "remoto": cada comando é repassado por SSH ao servidor de controle
(o estado, os acessos às VPNs e o agendamento ficam lá). `instalar-controle` envia
o motor e a config; `agendar` cria o timer de vigilância (systemd).
"""
import io
import os
import shlex
import subprocess
import sys
import tarfile
from pathlib import Path

from .ssh import OPTS

RAIZ = Path(__file__).resolve().parent.parent
NO_CONTROLE = "AT_NO_CONTROLE"


def deve_encaminhar(cfg):
    return cfg.remoto and os.environ.get(NO_CONTROLE) != "1"


def encaminhar(cfg, argv):
    alvo, d = cfg.controle["remoto"], cfg.controle["dir"]
    remoto = f"{NO_CONTROLE}=1 {shlex.quote(d)}/bin/atualizem " + " ".join(shlex.quote(a) for a in argv)
    return subprocess.call(["ssh", *OPTS, alvo, remoto])


def _tar():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for p in ("atualizem", "remote", "bin", "experts", "SKILL.md", "README.md", "references", "config.example.toml"):
            if (RAIZ / p).exists():
                t.add(RAIZ / p, arcname=p, filter=lambda i: None if "__pycache__" in i.name else i)
    return buf.getvalue()


def enviar_config(cfg, log=print):
    alvo = cfg.controle["remoto"]
    log(f"enviando a config para {alvo} …")
    r = subprocess.run(["ssh", *OPTS, alvo, "mkdir -p ~/.config/atualizem-tudo && "
                        "cat > ~/.config/atualizem-tudo/config.toml && chmod 600 ~/.config/atualizem-tudo/config.toml"],
                       input=cfg.caminho.read_bytes(), capture_output=True)
    if r.returncode != 0:
        raise SystemExit(f"falhou ao copiar a config: {r.stderr.decode(errors='replace')[-300:]}")


def instalar(cfg, log=print):
    alvo, d = cfg.controle["remoto"], cfg.controle["dir"]
    log(f"enviando o motor para {alvo}:{d} …")
    r = subprocess.run(["ssh", *OPTS, alvo, f"mkdir -p {shlex.quote(d)} && tar -xz -C {shlex.quote(d)} && "
                        f"chmod +x {shlex.quote(d)}/bin/atualizem && python3 -c 'import tomllib' && echo OK"],
                       input=_tar(), capture_output=True)
    if b"OK" not in r.stdout:
        raise SystemExit(f"falhou: {r.stderr.decode(errors='replace').strip()[-300:]}\n"
                         "(o servidor de controle precisa de Python 3.11+)")
    enviar_config(cfg, log)
    from .config import dir_config
    meus = dir_config() / "experts"
    if meus.is_dir() and any(meus.iterdir()):
        log("enviando suas especialidades …")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            t.add(meus, arcname="experts")
        subprocess.run(["ssh", *OPTS, alvo, "mkdir -p ~/.config/atualizem-tudo && tar -xz -C ~/.config/atualizem-tudo"],
                       input=buf.getvalue(), check=True)
    log(f"pronto. Teste com: atualizem testar  (vai rodar em {alvo})")


UNIT = """[Unit]
Description=atualizem-tudo: vigilância de CVEs da frota
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
Environment={env}=1
ExecStart={exe} vigiar{extra}
"""
TIMER = """[Unit]
Description=atualizem-tudo: vigilância periódica

[Timer]
OnCalendar={quando}
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
"""


def agendar(quando="*-*-* 06:00:00", aplicar=False, log=print):
    """Cria o timer na máquina onde está rodando (no remoto, se o comando foi encaminhado)."""
    exe = RAIZ / "bin" / "atualizem"
    root = os.geteuid() == 0
    d = Path("/etc/systemd/system") if root else Path("~/.config/systemd/user").expanduser()
    d.mkdir(parents=True, exist_ok=True)
    (d / "atualizem-vigiar.service").write_text(
        UNIT.format(env=NO_CONTROLE, exe=exe, extra=" --aplicar" if aplicar else ""))
    (d / "atualizem-vigiar.timer").write_text(TIMER.format(quando=quando))
    base = ["systemctl"] + ([] if root else ["--user"])
    subprocess.run(base + ["daemon-reload"], check=False)
    r = subprocess.run(base + ["enable", "--now", "atualizem-vigiar.timer"], capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"não consegui ativar o timer: {r.stderr.strip()}")
    log(f"timer ativo ({quando}){' — APLICA as ondas automáticas da política' if aplicar else ' — só vigia e avisa'}")
    if not root:
        log("dica: para rodar sem sessão aberta, `loginctl enable-linger $USER`")
