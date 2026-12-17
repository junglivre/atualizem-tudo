"""Coleta paralela (somente leitura) + parse da saída do remote/collect.sh."""
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import re

from . import experts as experts_mod, ssh

SCRIPT = Path(__file__).resolve().parent.parent / "remote" / "collect.sh"


class ColetaErro(Exception):
    pass


def parse(texto):
    fatos, pacotes, advs, stacks, fonte, fim = {}, [], [], [], {}, False
    for linha in texto.splitlines():
        p = linha.split("\t")
        t = p[0]
        if t == "K" and len(p) >= 3:
            fatos[p[1]] = p[2].strip()
        elif t == "S" and len(p) >= 3:
            v = p[2].strip()
            velho = next((x for x in stacks if x["nome"] == p[1]), None)
            if velho is None:
                stacks.append({"nome": p[1], "versao": v})
            elif velho["versao"] in ("present", "") and v not in ("present", ""):
                velho["versao"] = v   # detecção da especialidade e a embutida: fica a mais rica
        elif t == "P" and len(p) >= 6:
            pacotes.append({"nome": p[1], "atual": p[2], "novo": p[3], "seg": p[4] == "1",
                            "origem": p[5], "fonte": ""})
        elif t == "R" and len(p) >= 3:
            fonte[p[1]] = p[2].strip()
        elif t == "X" and len(p) >= 3:
            fatos.setdefault("stack_pendente", [])
            fatos["stack_pendente"].append(f"{p[1]}: {p[2].strip()}")
        elif t == "A" and len(p) >= 4:
            advs.append({"id": p[1], "severidade": p[2], "pacote": p[3]})
        elif t == "END":
            fim = True
    if not fim:
        raise ColetaErro("saída truncada (sem END)")
    pm = fatos.get("pkg_mgr")
    for p in pacotes:
        p["fonte"] = fonte.get(p["nome"], p["nome"] if pm in ("apt", "apk", "pkg") else "")
    if pm in ("dnf", "yum"):
        _marcar_rpm(pacotes, advs)
    if pm == "pkg":
        # pkg audit (VuXML) diz quais pacotes instalados estão vulneráveis
        vulneraveis = {a["pacote"] for a in advs}
        for p in pacotes:
            # sistema base: FreeBSD-base (freebsd-update) ou FreeBSD-* (pkgbase) = SA/errata
            if p["nome"] in vulneraveis or p["nome"].startswith("FreeBSD-"):
                p["seg"] = True
    return fatos, pacotes, stacks, advs


def _marcar_rpm(pacotes, advs):
    """dnf check-update não diz o que é segurança; o updateinfo diz (nome-versão.arch)."""
    for p in pacotes:
        base, _, arch = p["nome"].rpartition(".")
        ver = p["novo"].split(":", 1)[-1]
        for a in advs:
            if a["pacote"].startswith(base + "-") and a["pacote"].endswith("." + arch) and ver in a["pacote"]:
                p["seg"] = True
                if not a["id"].startswith("CVE-"):
                    p["origem"] = f"{a['id']} {a['severidade']}"


def script(experts):
    return re.sub(r"^# @@ESPECIALIDADES@@.*$", lambda m: experts_mod.bloco_coleta(experts),
                  SCRIPT.read_text(), flags=re.M)


def coletar(h, experts=None):
    if h.desativado:
        raise ColetaErro(f"desativado: {h.desativado}")
    script_ = script(experts or {})
    remoto = ssh.como_root({"AT_REFRESH": "1" if h.refresh else "0"})
    ultimo = None
    for porta in (h.portas or [None]):
        rc, out, err = ssh.rodar(h, remoto, stdin=script_, timeout=h.timeout, porta=porta)
        if rc != 0 and "END" not in out:
            ultimo = ssh.ultima_linha(err, rc)
            if "sudo" in ultimo and "password" in ultimo:
                ultimo = "usuário sem root e sem sudo sem senha (NOPASSWD)"
            continue
        try:
            return (*parse(out), porta)
        except ColetaErro as e:
            ultimo = str(e)
    raise ColetaErro(ultimo or "falha desconhecida")


def coletar_todos(hosts, paralelo=4, experts=None):
    """Gera (host, resultado|None, erro|None) conforme cada coleta termina."""
    with ThreadPoolExecutor(max_workers=max(1, paralelo)) as ex:
        futs = {ex.submit(coletar, h, experts): h for h in hosts}
        for f in as_completed(futs):
            h = futs[f]
            try:
                yield h, f.result(), None
            except ColetaErro as e:
                yield h, None, str(e)
            except Exception as e:  # noqa: BLE001 — um host não derruba os outros
                yield h, None, f"erro interno: {e}"
