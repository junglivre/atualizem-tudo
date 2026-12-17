"""Descobre candidatos a servidor para montar a config (nada é contatado aqui).

Fontes: ~/.ssh/config, ~/.ssh/known_hosts (entradas não hasheadas), histórico do shell
(bash, zsh, fish) e peers do Tailscale / NetBird.
"""
import json
import re
import shlex
import subprocess
from pathlib import Path

from .config import aliases_ssh_config

CASA = Path.home()
GIT = re.compile(r"(github|gitlab|bitbucket|codeberg|sr\.ht|azure\.com|heroku)", re.I)
OPCS_COM_VALOR = set("BbcDEeFIiJLlmOoPpQRSWw")


def _add(cands, alvo, fonte, porta=None, usuario=None, jump=None):
    alvo = alvo.strip().strip("[]")
    if not alvo or GIT.search(alvo) or alvo in ("localhost", "127.0.0.1", "::1"):
        return
    c = cands.setdefault(alvo, {"alvo": alvo, "fontes": [], "portas": set(), "usuarios": set(),
                                "jump": None, "vezes": 0})
    if fonte not in c["fontes"]:
        c["fontes"].append(fonte)
    if porta:
        c["portas"].add(int(porta))
    if usuario:
        c["usuarios"].add(usuario)
    if jump:
        c["jump"] = jump
    if fonte == "historico":
        c["vezes"] += 1


def _parse_ssh(args):
    """Argumentos de um `ssh ...` → (usuario, host, porta, jump) ou None."""
    porta = usuario = jump = None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            i += 1
            break
        if a.startswith("-") and len(a) > 1:
            op = a[1]
            if op in OPCS_COM_VALOR:
                val = a[2:] or (args[i + 1] if i + 1 < len(args) else "")
                i += 1 if a[2:] else 2
                if op == "p":
                    porta = val
                elif op == "l":
                    usuario = val
                elif op == "J":
                    jump = val
                elif op == "o" and val.lower().startswith("port="):
                    porta = val.split("=", 1)[1]
                continue
            i += 1
            continue
        break
    if i >= len(args):
        return None
    alvo = args[i]
    if alvo.startswith("ssh://"):
        alvo = alvo[6:]
    if "@" in alvo:
        usuario, alvo = alvo.rsplit("@", 1)
    if alvo.count(":") == 1 and not porta:
        alvo, p = alvo.split(":")
        porta = p if p.isdigit() else None
    if not re.match(r"^[A-Za-z0-9_.:-]+$", alvo) or "$" in alvo:
        return None
    return usuario, alvo, porta, jump


def _historicos():
    linhas = []
    for f in (".bash_history", ".zsh_history"):
        p = CASA / f
        if p.exists():
            for l in p.read_text(errors="replace").splitlines():
                linhas.append(l.split(";", 1)[1] if l.startswith(": ") and ";" in l else l)
    fish = CASA / ".local/share/fish/fish_history"
    if fish.exists():
        for l in fish.read_text(errors="replace").splitlines():
            if l.startswith("- cmd: "):
                linhas.append(l[7:].replace("\\\\", "\\"))
    return linhas


def do_historico(cands):
    for l in _historicos():
        for trecho in re.split(r"[;&|]+", l):
            try:
                t = shlex.split(trecho)
            except ValueError:
                continue
            while t and ("=" in t[0] or t[0] in ("sudo", "exec", "command", "time")):
                t = t[1:]
            if not t or t[0] not in ("ssh", "ssh-copy-id", "mosh"):
                continue
            r = _parse_ssh(t[1:])
            if r:
                usuario, alvo, porta, jump = r
                _add(cands, alvo, "historico", porta, usuario, jump)


def do_known_hosts(cands):
    p = CASA / ".ssh/known_hosts"
    if not p.exists():
        return
    for l in p.read_text(errors="replace").splitlines():
        if not l or l.startswith(("#", "|1|", "@")):
            continue
        for h in l.split()[0].split(","):
            m = re.match(r"^\[(.+)\]:(\d+)$", h)
            if m:
                _add(cands, m.group(1), "known_hosts", m.group(2) if m.group(2) != "22" else None)
            else:
                _add(cands, h, "known_hosts")


def _json_cmd(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def das_malhas(cands):
    ts = _json_cmd(["tailscale", "status", "--json"])
    for p in (ts or {}).get("Peer", {}).values():
        if str(p.get("OS", "")).lower() == "linux":
            nome = (p.get("DNSName") or "").rstrip(".") or p.get("HostName")
            if nome:
                _add(cands, nome, "tailscale")
    nb = _json_cmd(["netbird", "status", "--json"])
    for p in ((nb or {}).get("peers") or {}).get("details", []) or []:
        nome = p.get("fqdn") or p.get("netbirdIp", "").split("/")[0]
        if nome:
            _add(cands, nome, "netbird")


def descobrir():
    cands = {}
    for a in aliases_ssh_config():
        _add(cands, a, "ssh_config")
    do_historico(cands)
    do_known_hosts(cands)
    das_malhas(cands)
    out = []
    for c in cands.values():
        c["portas"], c["usuarios"] = sorted(c["portas"]), sorted(c["usuarios"])
        out.append(c)
    # ssh_config primeiro (já configurado), depois o que mais aparece no histórico
    out.sort(key=lambda c: ("ssh_config" not in c["fontes"], -c["vezes"], c["alvo"]))
    return out
