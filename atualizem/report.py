"""Relatório de segurança da frota em Markdown (a partir do estado: última coleta e análise).

Pensado para mandar a cliente, gestor ou ticket: resumo, o que é grave primeiro, situação de cada
servidor, problemas que escondem atualização (repositório com erro, host inacessível) e o que foi
feito nas últimas horas.
"""
import time

from . import db
from .cves import ORDEM

ICONE = {"urgente": "🔴", "critica": "🔴", "alta": "🟠", "media": "🟡", "baixa": "🟢", "ok": "🟢",
         "sem-dados": "⚪"}


def _quando(ts):
    if not ts:
        return "nunca"
    d = time.time() - ts
    if d < 3600:
        return f"há {int(d // 60)} min"
    if d < 86400:
        return f"há {int(d // 3600)} h"
    return f"há {int(d // 86400)} d"


def _tab(cab, linhas):
    out = ["| " + " | ".join(cab) + " |", "|" + "---|" * len(cab)]
    out += ["| " + " | ".join(str(c).replace("|", "\\|") for c in l) + " |" for l in linhas]
    return out


def dados(con, hosts, horas=24):
    nomes = {h.nome: h for h in hosts}
    linhas_h = {r["nome"]: r for r in con.execute("SELECT * FROM hosts") if r["nome"] in nomes}
    todas = [dict(r) for r in con.execute("SELECT * FROM vulns ORDER BY score DESC") if r["host"] in nomes]
    vulns = [v for v in todas if v["corrigida"]]
    sem_fix = [v for v in todas if not v["corrigida"]]
    stacks = {}
    for r in con.execute("SELECT host, nome, versao FROM stacks"):
        if r["host"] in nomes:
            stacks.setdefault(r["host"], []).append(f"{r['nome']} {r['versao']}".strip())
    desde = time.time() - horas * 3600
    execs = [dict(r) for r in con.execute("SELECT * FROM execucoes WHERE em >= ? ORDER BY em", (desde,))
             if r["host"] in nomes]

    por_host = []
    for nome, h in nomes.items():
        r = linhas_h.get(nome)
        f = db.fatos(r) if r else {}
        vs = [v for v in vulns if v["host"] == nome]
        cont = {p: len({v["cve"] for v in vs if v["prioridade"] == p}) for p in ORDEM}
        coletado = r["coletado_em"] if r else None
        falhou = bool(r and r["erro"] and (not coletado or (r["tentado_em"] or 0) > coletado))
        if not coletado:
            situacao = "sem-dados"
        else:
            situacao = next((p for p in ORDEM[:3] if cont[p]), "ok")
        por_host.append({
            "host": nome, "grupo": h.grupo, "so": f.get("os_name", ""), "situacao": situacao,
            "contagem": cont, "updates": r["n_updates"] if r else 0, "seguranca": r["n_seg"] if r else 0,
            "reboot": bool(r and r["reboot"]), "coletado_em": coletado, "falhou_ultima": falhou,
            "erro": (r["erro"] or "") if r else "", "repo_falhou": f.get("repo_falhou", ""),
            "servicos_antigos": f.get("svc_restart", ""), "stack_pendente": f.get("stack_pendente", []),
            "protegido": bool(h.protegido), "stacks": stacks.get(nome, []),
            "sem_correcao": sorted({v["cve"] for v in sem_fix if v["host"] == nome
                                    and v["prioridade"] in ("urgente", "critica", "alta")}),
        })

    # CVEs agregadas (uma linha por CVE, com os hosts afetados)
    agg = {}
    for v in vulns:
        a = agg.setdefault(v["cve"], {"cve": v["cve"], "prioridade": v["prioridade"], "cvss": v["cvss"],
                                      "epss": v["epss"], "kev": bool(v["kev"]), "resumo": v["resumo"] or "",
                                      "hosts": set(), "pacotes": set(), "score": v["score"] or 0})
        a["hosts"].add(v["host"])
        a["pacotes"].update(p for p in (v["pacotes"] or "").split() if p)
        if ORDEM.index(v["prioridade"]) < ORDEM.index(a["prioridade"]):
            a["prioridade"] = v["prioridade"]
    cves_ = sorted(agg.values(), key=lambda a: (ORDEM.index(a["prioridade"]), -a["score"], -len(a["hosts"])))
    for a in cves_:
        a["hosts"], a["pacotes"] = sorted(a["hosts"]), sorted(a["pacotes"])
    return {"gerado_em": int(time.time()), "horas": horas, "hosts": por_host, "cves": cves_, "execucoes": execs}


def markdown(d, top=15, titulo="Relatório de segurança da frota"):
    hs, cv = d["hosts"], d["cves"]
    com_dados = [h for h in hs if h["coletado_em"]]
    graves = [h for h in hs if h["situacao"] in ("urgente", "critica")]
    altas = [h for h in hs if h["situacao"] == "alta"]
    kev = [c for c in cv if c["kev"]]
    L = [f"# {titulo}", "",
         f"Gerado em {time.strftime('%d/%m/%Y %H:%M', time.localtime(d['gerado_em']))} pelo "
         "[atualizem-tudo](https://github.com/junglivre/atualizem-tudo), a partir da última coleta de cada servidor.", "",
         "## Resumo", ""]
    L += _tab(["", "Quantos"], [
        ["Servidores", len(hs)],
        ["🔴 Com CVE urgente (explorada) ou crítica", len(graves)],
        ["🟠 Com CVE alta", len(altas)],
        ["🟢 Sem CVE corrigível pendente", len([h for h in hs if h["situacao"] == "ok"])],
        ["⚪ Sem dados (inacessível / nunca coletado)", len(hs) - len(com_dados)],
        ["CVEs exploradas de fato (CISA KEV) na frota", len(kev)],
        ["Atualizações pendentes (de segurança)", f"{sum(h['updates'] for h in hs)} "
                                                  f"({sum(h['seguranca'] for h in hs)})"],
        ["Aguardando reboot", len([h for h in hs if h["reboot"]])],
        ["Repositório com erro (atualizações escondidas)", len([h for h in hs if h["repo_falhou"]])],
    ])

    L += ["", "## O que é grave primeiro", ""]
    graves_cv = [c for c in cv if c["prioridade"] in ("urgente", "critica")][:top]
    if not graves_cv:
        L.append("Nenhuma CVE urgente ou crítica corrigível pendente. 🎉")
    else:
        L += _tab(["", "CVE", "CVSS", "EPSS", "Servidores", "Pacotes", "Resumo"], [
            [ICONE[c["prioridade"]] + (" KEV" if c["kev"] else ""),
             f"[{c['cve']}](https://nvd.nist.gov/vuln/detail/{c['cve']})",
             c["cvss"] or "—", f"{c['epss']:.0%}" if c["epss"] else "—",
             ", ".join(c["hosts"][:6]) + (f" +{len(c['hosts']) - 6}" if len(c["hosts"]) > 6 else ""),
             " ".join(c["pacotes"][:3]) + (" …" if len(c["pacotes"]) > 3 else ""),
             c["resumo"].replace("\n", " ")[:90]] for c in graves_cv])
        resto = len([c for c in cv if c["prioridade"] in ("urgente", "critica")]) - len(graves_cv)
        if resto > 0:
            L.append(f"\n… e mais {resto} CVE(s) urgentes/críticas (`atualizem vulns --min critica`).")

    L += ["", "## Situação por servidor", ""]
    ordem = {k: i for i, k in enumerate(["urgente", "critica", "alta", "sem-dados", "ok"])}
    linhas = []
    for h in sorted(hs, key=lambda x: (ordem.get(x["situacao"], 9), x["host"])):
        c = h["contagem"]
        cves_txt = " · ".join(f"{k} {c[k]}" for k in ORDEM[:3] if c[k]) or "—"
        obs = []
        if h["reboot"]:
            obs.append("reboot pendente")
        if h["repo_falhou"]:
            obs.append("repositório com erro")
        if h["falhou_ultima"]:
            obs.append("última coleta falhou")
        if h["protegido"]:
            obs.append("protegido")
        linhas.append([ICONE.get(h["situacao"], "⚪"), h["host"], h["grupo"] or "—", h["so"] or "—", cves_txt,
                       f"{h['updates']} ({h['seguranca']})", ", ".join(obs) or "—", _quando(h["coletado_em"])])
    L += _tab(["", "Servidor", "Grupo", "Sistema", "CVEs (urg · crít · alta)", "Pendentes (seg.)",
               "Observações", "Coleta"], linhas)

    probs = []
    for h in hs:
        if not h["coletado_em"] or h["falhou_ultima"]:
            probs.append(f"- **{h['host']}**: sem acesso. {h['erro'][:160] or 'nunca coletado'}. "
                         "Servidor sem acesso não está atualizado.")
        if h["repo_falhou"]:
            probs.append(f"- **{h['host']}**: repositório com erro ({h['repo_falhou'].strip()[:160]}). "
                         "Atualizações desse repositório não aparecem até ele voltar.")
        if h["servicos_antigos"]:
            probs.append(f"- **{h['host']}**: serviços ainda usando biblioteca antiga ({h['servicos_antigos'][:120]}). "
                         "A correção só vale depois de reiniciá-los.")
        if h["sem_correcao"]:
            probs.append(f"- **{h['host']}**: {len(h['sem_correcao'])} CVE(s) urgente/crítica/alta **sem correção** "
                         f"no repositório ({', '.join(h['sem_correcao'][:5])}). Precisa de mitigação.")
        for x in h["stack_pendente"]:
            probs.append(f"- **{h['host']}**: atualização de stack disponível ({x}).")
    if probs:
        L += ["", "## Pontos de atenção", ""] + probs

    if d["execucoes"]:
        L += ["", f"## Feito nas últimas {d['horas']}h", ""]
        L += _tab(["Quando", "Servidor", "Onda", "Resultado", "Detalhe"], [
            [time.strftime("%d/%m %H:%M", time.localtime(e["em"])), e["host"], e["onda"], e["status"],
             (e["detalhe"] or "")[:120]] for e in d["execucoes"]])

    L += ["", "## Próximos passos", ""]
    passos = []
    if graves:
        passos.append(f"Aplicar a onda 1 (CVEs urgentes/críticas) em {len(graves)} servidor(es): "
                      "`atualizem plano --modo criticas` e `atualizem aplicar --onda 1`.")
    if altas or graves:
        passos.append("Aplicar a onda 2 (CVEs altas).")
    if any(h["reboot"] for h in hs):
        passos.append("Agendar janela de reboot para os servidores com reboot pendente (kernel/libc novos só valem depois).")
    if any(not h["coletado_em"] or h["falhou_ultima"] for h in hs):
        passos.append("Restabelecer o acesso aos servidores sem dados.")
    if any(h["repo_falhou"] for h in hs):
        passos.append("Corrigir os repositórios com erro e coletar de novo.")
    L += [f"{i}. {p}" for i, p in enumerate(passos, 1)] or ["Nada pendente. Manter a vigilância (`atualizem agendar`)."]
    return "\n".join(L) + "\n"


# ---------------- aviso (Telegram, ntfy, Discord…) ----------------
ROTULO = {"urgente": "URGENTE", "critica": "CRÍTICA", "alta": "ALTA", "media": "MÉDIA", "baixa": "BAIXA"}


def aviso(con, novos, maximo=8):
    """CVEs graves novas → (título, texto) para os canais de aviso. Agrupa por CVE (uma CVE em
    vários servidores vira um item só), KEV e maior score primeiro, com pacote, versão e se já
    existe atualização."""
    chaves = {(n["host"], n["cve"]) for n in novos}
    linhas = [r for r in con.execute("SELECT * FROM vulns WHERE prioridade IN ('urgente','critica')")
              if (r["host"], r["cve"]) in chaves]
    por = {}
    for r in linhas:
        por.setdefault(r["cve"], []).append(r)
    ordem = sorted(por.values(), key=lambda rs: (-max(x["kev"] or 0 for x in rs),
                                                  -max(x["score"] or 0 for x in rs), rs[0]["cve"]))
    hosts = {r["host"] for r in linhas}
    titulo = f"🚨 atualizem-tudo: {len(por)} CVE(s) grave(s) nova(s) em {len(hosts)} servidor(es)"
    blocos = []
    for rs in ordem[:maximo]:
        r = rs[0]
        cab = f"{r['cve']} — {ROTULO.get(r['prioridade'], r['prioridade'])}"
        if any(x["kev"] for x in rs):
            cab += " (KEV: explorada de fato)"
        if r["cvss"]:
            cab += f" · CVSS {r['cvss']:.1f}"
        if r["epss"]:
            cab += f" · EPSS {r['epss'] * 100:.0f}%"
        b = [cab]
        if r["resumo"]:
            res = " ".join(r["resumo"].split())
            b.append(res[:160] + ("…" if len(res) > 160 else ""))
        # pacote e versões (as do primeiro pacote afetado; avisa se variam entre servidores)
        pac = (r["pacotes"] or "").split()
        if pac:
            vers = set()
            for x in rs:
                p = (x["pacotes"] or "").split()
                v = con.execute("SELECT atual, novo FROM pacotes WHERE host=? AND nome=?",
                                (x["host"], p[0] if p else "")).fetchone()
                if v:
                    vers.add((v["atual"], v["novo"]))
            nome = pac[0] + (f" (+{len(pac) - 1})" if len(pac) > 1 else "")
            if len(vers) == 1:
                at, nv = next(iter(vers))
                b.append(f"pacote: {nome} {at} → {nv}" if nv else f"pacote: {nome} {at}")
            else:
                b.append(f"pacote: {nome} (versões variam por servidor)")
        if all(x["corrigida"] for x in rs):
            b.append("✅ tem atualização")
        elif not any(x["corrigida"] for x in rs):
            b.append("⚠️ SEM CORREÇÃO no repositório — precisa de mitigação")
        else:
            b.append("✅ atualização em parte dos servidores; ⚠️ sem correção nos outros")
        hs = sorted({x["host"] for x in rs})
        b.append(f"servidores ({len(hs)}): {', '.join(hs[:8])}{' …' if len(hs) > 8 else ''}")
        blocos.append("\n".join(b))
    if len(ordem) > maximo:
        blocos.append(f"+{len(ordem) - maximo} outra(s): atualizem vulns")
    blocos.append("Corrigir: peça \"atualizem tudo, só as críticas\" ou rode `atualizem aplicar --onda 1`.")
    texto = "\n\n".join(blocos)
    return titulo, texto[:3800]
