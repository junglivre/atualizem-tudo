"""`atualizem cve CVE-AAAA-NNNN`: essa CVE pega quem na frota? (consulta ao vivo, só leitura)."""
import shlex
from concurrent.futures import ThreadPoolExecutor

from . import cves, db, ssh


def checar(con, cfg, hosts, cve, log=print):
    cve = cve.upper()
    afetados, base = cves.afetados_osv(cve)
    kevs = cves.kev(con, cfg.cve.get("cache_horas", 12))
    ep = cves.epss(con, [cve]).get(cve)
    cvss, sev = cves._sev_registro(base)
    info = {"cve": cve, "kev": cve in kevs, "kev_info": kevs.get(cve), "epss": ep, "cvss": cvss,
            "severidade_distro": sev, "resumo": (base.get("summary") or base.get("details") or "")[:300],
            "ecossistemas": {e: [{"fonte": s, "corrigida_em": f} for s, f in v] for e, v in afetados.items()},
            "hosts": []}

    # SQLite só nesta thread: lê tudo antes de paralelizar
    estado = {r["nome"]: (db.fatos(r), r["porta_ok"]) for r in con.execute("SELECT * FROM hosts")}

    def um(h):
        f, porta = estado.get(h.nome, ({}, None))
        if not f:
            return {"host": h.nome, "status": "sem-coleta", "detalhe": "rode `atualizem coletar` antes"}
        if f.get("pkg_mgr") == "pkg":
            rc, out, err = ssh.rodar(h, ssh.como_root({}, f"sh -c {shlex.quote(cves.CHECA_PKG)} - {cve}"),
                                     timeout=120, porta=porta)
            if "END" not in out:
                return {"host": h.nome, "status": "erro", "detalhe": ssh.ultima_linha(err, rc)}
            vuln = [x.split("\t")[1] for x in out.splitlines() if x.startswith("VULN\t")]
            if vuln:
                return {"host": h.nome, "status": "VULNERAVEL", "pacotes": vuln, "detalhe": " ".join(vuln[:4])}
            return {"host": h.nome, "status": "corrigido-ou-nao-afetado", "detalhe": "VuXML: nenhum pacote afetado"}
        if f.get("pkg_mgr") in ("apt", "apk"):
            eco = cves.ecossistema(f)
            alvo = afetados.get(eco)
            if not alvo:
                return {"host": h.nome, "status": "sem-dados",
                        "detalhe": f"{eco}: sem registro da CVE nessa distro (não afetado ou fora do OSV)"}
            entrada = "\n".join(f"{s} {fx or '-'}" for s, fx in alvo) + "\n"
            script = cves.CHECA_DEB if f["pkg_mgr"] == "apt" else cves.CHECA_APK
            rc, out, err = ssh.rodar(h, "sh -c " + shlex.quote(script), stdin=entrada, timeout=90, porta=porta)
            if "END" not in out:
                return {"host": h.nome, "status": "erro", "detalhe": ssh.ultima_linha(err, rc)}
            linhas = [x.split("\t") for x in out.splitlines() if x and x != "END"]
            vuln = [x for x in linhas if x[0] == "VULN"]
            semfix = [x for x in linhas if x[0] == "SEMFIX"]
            if vuln:
                return {"host": h.nome, "status": "VULNERAVEL", "pacotes": sorted({x[2] for x in vuln}),
                        "detalhe": f"{vuln[0][2]} {vuln[0][3]} < {vuln[0][4]}"}
            if semfix:
                return {"host": h.nome, "status": "VULNERAVEL-SEM-CORRECAO", "pacotes": sorted({x[2] for x in semfix}),
                        "detalhe": "a distro ainda não publicou correção: mitigar"}
            if linhas:
                return {"host": h.nome, "status": "corrigido", "detalhe": f"{linhas[0][2]} {linhas[0][3]}"}
            return {"host": h.nome, "status": "nao-instalado", "detalhe": ", ".join(s for s, _ in alvo)}
        if f.get("pkg_mgr") in ("dnf", "yum"):
            pm = f["pkg_mgr"]
            rc, out, err = ssh.rodar(h, ssh.como_root({}, f"{pm} -q --setopt=skip_if_unavailable=True updateinfo list --cve {cve}"), timeout=120, porta=porta)
            if rc != 0:
                return {"host": h.nome, "status": "erro", "detalhe": ssh.ultima_linha(err, rc)}
            pend = [l.split()[-1] for l in out.splitlines() if l.strip()]
            if pend:
                return {"host": h.nome, "status": "VULNERAVEL", "pacotes": pend, "detalhe": "errata pendente"}
            return {"host": h.nome, "status": "corrigido-ou-nao-afetado", "detalhe": "nenhuma errata pendente"}
        return {"host": h.nome, "status": "sem-dados", "detalhe": f"gerenciador {f.get('pkg_mgr')} não suportado"}

    with ThreadPoolExecutor(max_workers=max(1, cfg.politica["paralelo"])) as ex:
        info["hosts"] = list(ex.map(um, hosts))
    return info
