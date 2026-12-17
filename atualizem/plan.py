"""Plano de atualização em ondas, com a vulnerabilidade mandando na ordem.

Onda 1: só os pacotes que corrigem CVE urgente (CISA KEV) ou crítica.
Onda 2: só os pacotes que corrigem CVE alta (ou com EPSS alto).
Onda 3: o resto (atualização completa do SO + painéis), quando der.
Hipervisores (Proxmox) não fazem atualização parcial: entram com atualização completa,
um nó por vez, na onda da pior CVE que tiverem.
"""
import json
import re
import time

from . import db
from .config import dir_estado, modo_efetivo

ONDAS = {1: ("urgente", "critica"), 2: ("alta",), 3: ()}
NOME_ONDA = {1: "CVEs urgentes/críticas", 2: "CVEs altas", 3: "resto (atualização geral)"}
AUTO = {"relatorio": set(), "criticas": {1, 2}, "tudo": {1, 2, 3}}
KERNEL_FONTE = re.compile(r"^linux-(image|modules|kbuild|libc-dev|headers|compiler|tools|cloud-tools)")
KERNEL_META = re.compile(r"^linux-(image|headers)-(amd64|arm64|cloud-amd64|cloud-arm64|rt-amd64|generic|"
                         r"virtual|lowlatency|aws|azure|gcp|oracle|kvm|oem-[\w.-]+|generic-hwe-[\d.]+|"
                         r"virtual-hwe-[\d.]+)$")


def especialidades_do_host(con, nome, experts):
    """Especialidades detectadas no host (pela última coleta)."""
    tem = {r["nome"] for r in con.execute("SELECT nome FROM stacks WHERE host=?", (nome,))}
    return [e for n, e in experts.items() if n in tem]


def eh_hipervisor(con, nome, experts):
    return any(e.hipervisor or e.um_por_vez for e in especialidades_do_host(con, nome, experts))


def montar(con, hosts, experts, modo_pedido=None):
    itens = []
    for h in hosts:
        r = con.execute("SELECT * FROM hosts WHERE nome=?", (h.nome,)).fetchone()
        if not r or not r["coletado_em"]:
            continue
        esp = especialidades_do_host(con, h.nome, experts)
        hip = any(e.hipervisor or e.um_por_vez for e in esp)
        modo = modo_efetivo(h, modo_pedido)
        vulns = con.execute("SELECT * FROM vulns WHERE host=? AND corrigida=1 ORDER BY score DESC", (h.nome,)).fetchall()
        usados = set()
        pior = None
        for onda in (1, 2):
            vs = [v for v in vulns if v["prioridade"] in ONDAS[onda]]
            if not vs:
                continue
            pior = pior or onda
            if hip:
                continue
            pacs = {p for v in vs for p in v["pacotes"].split() if p}
            kernel = any(KERNEL_FONTE.match(p) for p in pacs)
            if kernel:
                # a correção do kernel vem num pacote NOVO (linux-image-X.Y.Z-N), puxado pelo metapacote
                pacs |= {x["nome"] for x in con.execute("SELECT nome FROM pacotes WHERE host=?", (h.nome,))
                         if KERNEL_META.match(x["nome"])}
            pacs = sorted(pacs - usados)
            if not pacs:
                continue
            usados |= set(pacs)
            it = _item(h, onda, "pacotes", modo, hip, pacs, vs, esp=esp)
            if kernel:
                it["kernel"] = True
                it["motivo"] = (it["motivo"] + "; " if it["motivo"] else "") + "kernel: só protege após reboot"
            itens.append(it)
        # onda 3 (ou onda da pior CVE, para hipervisor): atualização completa
        resto = (r["n_updates"] or 0) - len(usados)
        tem_stack = any(e.atualizar for e in esp) and h.stacks
        if resto > 0 or (tem_stack and not hip):
            onda = pior if hip and pior else 3
            vs = [v for v in vulns if v["prioridade"] in ONDAS.get(onda, ())] if hip else []
            itens.append(_item(h, onda, "completo" if hip else "geral", modo, hip, [], vs, resto, esp))
    plano = {"criado_em": int(time.time()), "modo_pedido": modo_pedido, "itens": itens}
    (dir_estado() / "plan.json").write_text(json.dumps(plano, ensure_ascii=False, indent=1))
    return plano


def _item(h, onda, acao, modo, hip, pacotes, vulns, resto=0, esp=()):
    auto = onda in AUTO[modo]
    motivo = ""
    conf = [e.nome for e in esp if e.confirmar and e.atualizar] if acao != "pacotes" else []
    if conf:
        auto, motivo = False, f"especialidade exige confirmação: {', '.join(conf)}"
    if hip and h.hipervisor != "auto":
        auto, motivo = False, "hipervisor: confirmar (um nó por vez)"
    if h.protegido:
        auto, motivo = False, "host protegido"
    forca = any(e.upgrade_so == "completo" for e in esp)
    upg = "dist-upgrade" if (forca or h.upgrade == "completo") else "upgrade"
    return {
        "host": h.nome, "grupo": h.grupo, "onda": onda, "acao": acao, "upgrade": upg,
        "pacotes": pacotes, "pendentes_resto": resto, "hipervisor": hip, "modo": modo,
        "auto": auto, "motivo": motivo, "reboot": h.reboot, "servicos": h.servicos,
        "stacks": bool(h.stacks) and acao != "pacotes",
        "especialidades": [e.nome for e in esp if e.atualizar],
        "cves": [{"cve": v["cve"], "prioridade": v["prioridade"], "cvss": v["cvss"], "kev": bool(v["kev"]),
                  "epss": v["epss"], "resumo": v["resumo"]} for v in vulns[:15]],
        "n_cves": len(vulns),
    }


def carregar():
    p = dir_estado() / "plan.json"
    if not p.exists():
        raise SystemExit("nenhum plano ainda. Rode: atualizem plano")
    return json.loads(p.read_text())


def texto(plano, con):
    linhas = []
    idade = int((time.time() - plano["criado_em"]) / 60)
    linhas.append(f"Plano gerado há {idade} min (modo pedido: {plano['modo_pedido'] or 'da config'})")
    for onda in (1, 2, 3):
        its = [i for i in plano["itens"] if i["onda"] == onda]
        if not its:
            continue
        linhas.append(f"\n== Onda {onda}: {NOME_ONDA[onda]} — {len(its)} host(s)")
        for i in sorted(its, key=lambda x: (x["hipervisor"], x["host"])):
            flag = "AUTO" if i["auto"] else "CONFIRMAR"
            o_que = (f"{len(i['pacotes'])} pacote(s): {' '.join(i['pacotes'][:8])}{' …' if len(i['pacotes']) > 8 else ''}"
                     if i["acao"] == "pacotes" else
                     f"{i['upgrade']} ({i['pendentes_resto']} pendentes)"
                     + (f" + {', '.join(i['especialidades'])}" if i['stacks'] and i['especialidades'] else ""))
            extra = f" [{i['motivo']}]" if i["motivo"] else ""
            linhas.append(f"  [{flag:9}] {i['host']}: {o_que}{extra}")
            for c in i["cves"][:4]:
                kev = " KEV" if c["kev"] else ""
                cv = f" CVSS {c['cvss']}" if c["cvss"] else ""
                ep = f" EPSS {c['epss']:.0%}" if c["epss"] else ""
                linhas.append(f"      {c['prioridade']:8} {c['cve']}{kev}{cv}{ep}  {c['resumo'][:70]}")
            if i["n_cves"] > 4:
                linhas.append(f"      … +{i['n_cves'] - 4} CVE(s)")
    if len(linhas) == 1:
        linhas.append("Nada pendente nos hosts coletados.")
    return "\n".join(linhas)
