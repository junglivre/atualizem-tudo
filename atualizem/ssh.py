"""Execução remota por SSH (chave, sem senha) ou local."""
import os
import re
import shlex
import subprocess

OPTS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4"]


def como_root(envs, cmd="sh -s"):
    """Roda como root: direto se já for root, senão `sudo -n` ou `doas -n` (sem senha)."""
    e = " ".join(f"{k}={shlex.quote(str(v))}" for k, v in envs.items() if v not in (None, ""))
    inner = f"env {e} {cmd}" if e else cmd
    return (f'if [ "$(id -u)" -eq 0 ]; then {inner}; '
            f'elif command -v sudo >/dev/null 2>&1; then sudo -n {inner}; else doas -n {inner}; fi')


def comando(h, remoto, porta=None, sem_chave=False):
    if h.local:
        return ["sh", "-c", remoto]
    cmd = ["ssh", *OPTS]
    p = porta or h.porta
    if p:
        cmd += ["-p", str(p)]
    chave = os.path.expanduser(h.chave) if h.chave and not sem_chave else None
    if chave:
        cmd += ["-i", chave]
        if h.so_chave:
            cmd += ["-o", "IdentitiesOnly=yes"]
    if h.jump and chave:
        # -J não repassa o -i para o salto: monta o ProxyCommand com a mesma chave
        m = re.match(r"^(?:([^@]+)@)?([^:]+)(?::(\d+))?$", h.jump)
        u, hj, pj = m.groups() if m else (None, h.jump, None)
        pc = (["ssh", *OPTS, "-i", chave] + (["-o", "IdentitiesOnly=yes"] if h.so_chave else [])
              + (["-p", pj] if pj else []) + (["-l", u] if u else []) + ["-W", "%h:%p", hj])
        cmd += ["-o", "ProxyCommand=" + " ".join(shlex.quote(x) for x in pc)]
    elif h.jump:
        cmd += ["-J", h.jump]
    if h.usuario:
        cmd += ["-l", h.usuario]
    return cmd + [h.destino, remoto]


def rodar(h, remoto, stdin=None, timeout=180, porta=None, sem_chave=False):
    """→ (rc, stdout, stderr). rc 255 = falha de conexão/timeout."""
    try:
        r = subprocess.run(comando(h, remoto, porta, sem_chave), input=stdin, capture_output=True, text=True,
                           timeout=timeout, env={**os.environ, "LC_ALL": "C"})
    except subprocess.TimeoutExpired:
        return 255, "", f"timeout ({timeout}s)"
    return r.returncode, r.stdout, r.stderr


def ultima_linha(err, rc):
    linhas = [x for x in (err or "").strip().splitlines() if x.strip()]
    return linhas[-1] if linhas else f"saída {rc}"


def resolver(h):
    """Para mostrar ao usuário: hostname/porta/usuário efetivos (`ssh -G`)."""
    if h.local:
        return {"hostname": "local", "port": "", "user": ""}
    cmd = ["ssh", "-G"] + (["-p", str(h.porta)] if h.porta else []) + \
          (["-l", h.usuario] if h.usuario else []) + (["-J", h.jump] if h.jump else []) + [h.destino]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return {}
    d = {}
    for linha in out.splitlines():
        k, _, v = linha.partition(" ")
        if k in ("hostname", "port", "user", "proxyjump", "proxycommand"):
            d[k] = v
    return d
