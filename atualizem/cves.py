"""Vulnerabilidades da frota e prioridade.

Fontes (todas públicas, sem chave de API):
- OSV.dev (Debian/Ubuntu): consulta cada pacote-fonte pendente DUAS vezes, na versão instalada e na
  versão que o update instala. O que some na segunda é exatamente o que o update corrige. O OSV faz a
  comparação de versões da distro (backports inclusos), sem falso positivo por número de versão.
- dnf updateinfo (RHEL/Alma/Rocky): o próprio host diz as CVEs e a severidade de cada errata.
- CISA KEV: CVEs com exploração confirmada em ataques reais → prioridade máxima.
- FIRST EPSS: probabilidade de exploração nos próximos 30 dias.
"""
import json
import math
import re
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from . import db

UA = {"User-Agent": "atualizem-tudo (+https://github.com/junglivre/atualizem-tudo)",
      "Content-Type": "application/json"}
OSV = "https://api.osv.dev/v1"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="

ORDEM = ["urgente", "critica", "alta", "media", "baixa"]
PESO = {"urgente": 5, "critica": 4, "alta": 3, "media": 2, "baixa": 1}
SEV_NORMAL = {  # Debian urgency / Ubuntu priority / RHEL severity → escala única
    "critical": "critical", "high": "high", "important": "high", "medium": "medium",
    "moderate": "medium", "low": "low", "negligible": "low", "unimportant": "low",
}
# pacotes que costumam atender a rede: CVE neles tende a ser explorável de fora
REDE = re.compile(r"^(openssh|openssl|nginx|apache2|httpd|exim4?|postfix|dovecot|bind9|samba|"
                  r"curl|glibc|libxml2|haproxy|squid|vsftpd|proftpd|pure-ftpd|php[0-9.]*|"
                  r"nodejs|redis|mariadb|mysql|postgresql|sudo|polkit|systemd|linux)")


# ---------- HTTP ----------
def _http(url, dados=None, timeout=40, tentativas=3):
    corpo = json.dumps(dados).encode() if dados is not None else None
    for i in range(tentativas):
        try:
            req = urllib.request.Request(url, data=corpo, headers=UA)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            if i == tentativas - 1:
                raise
        except (urllib.error.URLError, TimeoutError):
            if i == tentativas - 1:
                raise
        time.sleep(1.5 * (i + 1))
    return None


# ---------- extrair CVEs de link/texto ----------
RE_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def extrair_cves(entradas, buscar=True, maximo=8):
    """IDs, links ou texto → ([CVE…], [avisos]).

    Link com a CVE no endereço (NVD, cve.org, Ubuntu, Debian, Red Hat…) usa o próprio endereço.
    Link sem CVE (notícia, boletim) é baixado e as CVEs citadas são extraídas, mais citadas primeiro.
    Só a sequência CVE-AAAA-N é aproveitada da página: nada mais dela é usado.
    """
    achadas, avisos = [], []
    for e in entradas:
        ids = [x.upper() for x in RE_CVE.findall(e)]
        if not ids and buscar and re.match(r"^https?://", e):
            try:
                req = urllib.request.Request(e, headers={**UA, "Accept": "text/html,text/plain,*/*"})
                with urllib.request.urlopen(req, timeout=25) as r:
                    texto = r.read(3_000_000).decode("utf-8", "replace")
            except (urllib.error.URLError, TimeoutError, ValueError) as err:
                avisos.append(f"não consegui ler {e}: {err}")
                continue
            cont = {}
            for x in RE_CVE.findall(texto):
                cont[x.upper()] = cont.get(x.upper(), 0) + 1
            ids = sorted(cont, key=lambda k: (-cont[k], k))
            if not ids:
                avisos.append(f"nenhuma CVE citada em {e} (boletim de fornecedor? veja a versão afetada na página)")
            elif len(ids) > maximo:
                avisos.append(f"{e} cita {len(ids)} CVEs; usando as {maximo} mais citadas: confira se são as certas")
                ids = ids[:maximo]
            else:
                avisos.append(f"{e} → {', '.join(ids)}")
        elif not ids:
            avisos.append(f"'{e}' não tem um ID de CVE (formato CVE-AAAA-NNNN)")
        for x in ids:
            if x not in achadas:
                achadas.append(x)
    return achadas, avisos


# ---------- CVSS 3.x (base score a partir do vetor) ----------
_W = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44},
      "UI": {"N": .85, "R": .62}, "C": {"H": .56, "L": .22, "N": 0},
      "I": {"H": .56, "L": .22, "N": 0}, "A": {"H": .56, "L": .22, "N": 0}}


def _roundup(x):
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3(vetor):
    try:
        m = dict(p.split(":") for p in vetor.split("/")[1:])
        s = m["S"]
        pr = {"N": .85, "L": .68 if s == "C" else .62, "H": .5 if s == "C" else .27}[m["PR"]]
        iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["I"][m["I"]]) * (1 - _W["A"][m["A"]])
        imp = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if s == "C" else 6.42 * iss
        exp = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
        if imp <= 0:
            return 0.0
        return _roundup(min(1.08 * (imp + exp), 10)) if s == "C" else _roundup(min(imp + exp, 10))
    except (KeyError, ValueError, IndexError):
        return None


def prioridade(kev, cvss, sev, epss, epss_alto=0.10):
    cvss, epss = cvss or 0, epss or 0
    if kev:
        return "urgente"
    if cvss >= 9 or sev == "critical":
        return "critica"
    if cvss >= 7 or sev == "high" or epss >= epss_alto:
        return "alta"
    if cvss >= 4 or sev == "medium":
        return "media"
    return "baixa"


# ---------- KEV / EPSS ----------
def kev(con, horas=12):
    c = db.cache_get(con, "kev", horas * 3600)
    if c is None:
        d = _http(KEV_URL, timeout=60) or {"vulnerabilities": []}
        c = {v["cveID"]: {"nome": v.get("vulnerabilityName", ""), "desde": v.get("dateAdded", ""),
                          "ransomware": v.get("knownRansomwareCampaignUse", "") == "Known"}
             for v in d["vulnerabilities"]}
        db.cache_set(con, "kev", c)
        con.commit()
    return c


def epss(con, cves, horas=24):
    out, falta = {}, []
    for c in set(cves):
        v = db.cache_get(con, f"epss:{c}", horas * 3600)
        if v is None:
            falta.append(c)
        else:
            out[c] = v
    for i in range(0, len(falta), 80):
        lote = falta[i:i + 80]
        try:
            d = _http(EPSS_URL + ",".join(lote)) or {}
        except (urllib.error.URLError, TimeoutError):
            break
        achou = {x["cve"]: float(x["epss"]) for x in d.get("data", [])}
        for c in lote:
            out[c] = achou.get(c, 0.0)
            db.cache_set(con, f"epss:{c}", out[c])
    con.commit()
    return out


# ---------- OSV ----------
def ecossistema(fatos):
    os_id, ver, nome = fatos.get("os_id"), fatos.get("os_version", ""), fatos.get("os_name", "")
    if os_id == "debian" and ver:
        return f"Debian:{ver.split('.')[0]}"
    if os_id == "ubuntu" and ver:
        return f"Ubuntu:{ver}:LTS" if "LTS" in nome else f"Ubuntu:{ver}"
    if os_id == "alpine" and ver:
        return "Alpine:v" + ".".join(ver.split(".")[:2])
    return None


def _osv_batch(queries):
    """→ lista de listas de IDs (mesma ordem das queries)."""
    res = []
    for i in range(0, len(queries), 500):
        lote = queries[i:i + 500]
        d = _http(f"{OSV}/querybatch", {"queries": lote}) or {"results": [{}] * len(lote)}
        for q, r in zip(lote, d["results"]):
            ids = [v["id"] for v in r.get("vulns", [])]
            tok = r.get("next_page_token")
            while tok:  # pacote com muitas vulns: pagina individualmente
                p = _http(f"{OSV}/query", {**q, "page_token": tok}) or {}
                ids += [v["id"] for v in p.get("vulns", [])]
                tok = p.get("next_page_token")
            res.append(ids)
    return res


def _cves_do_registro(v):
    ids = set(x for x in (v.get("upstream", []) + v.get("aliases", [])) if x.startswith("CVE-"))
    m = re.match(r"^(?:DEBIAN|UBUNTU|ALPINE)-(CVE-\d+-\d+)$", v.get("id", ""))
    if m:
        ids.add(m.group(1))
    return ids


def _sev_registro(v):
    """→ (cvss, severidade-da-distro normalizada)."""
    cvss, sev = None, None
    for s in v.get("severity", []):
        if s.get("type") == "CVSS_V3" and cvss is None:
            cvss = cvss3(s.get("score", ""))
        elif s.get("type") == "Ubuntu":
            sev = SEV_NORMAL.get(str(s.get("score", "")).lower())
    for a in v.get("affected", []):
        u = (a.get("ecosystem_specific") or {}).get("urgency")
        if u and not sev:
            sev = SEV_NORMAL.get(str(u).lower().replace("*", "").strip())
    return cvss, sev


def analisar(con, cfg, nomes_hosts=None, log=print):
    """Recalcula a tabela vulns para os hosts coletados. Retorna resumo por host."""
    epss_alto = float(cfg.cve.get("epss_alto", 0.10))
    rows = [r for r in con.execute("SELECT * FROM hosts WHERE coletado_em IS NOT NULL")
            if not nomes_hosts or r["nome"] in nomes_hosts]
    kevs = kev(con, cfg.cve.get("cache_horas", 12))
    achados = {}   # host -> {cve: dict}

    # --- Debian/Ubuntu/Alpine via OSV (versão atual × versão nova) ---
    queries, chaves = [], []
    por_host_fonte = {}
    for r in rows:
        f = db.fatos(r)
        eco = ecossistema(f)
        if not eco:
            continue
        fontes = {}
        for p in con.execute("SELECT * FROM pacotes WHERE host=?", (r["nome"],)):
            if p["fonte"] and p["atual"]:
                fontes.setdefault((p["fonte"], p["atual"], p["novo"]), []).append(p["nome"])
        por_host_fonte[r["nome"]] = (eco, fontes)
        for (src, cur, new) in fontes:
            for ver in (cur, new):
                k = (eco, src, ver)
                if k not in chaves:
                    chaves.append(k)
                    queries.append({"package": {"name": src, "ecosystem": eco}, "version": ver})
    if queries:
        log(f"OSV: consultando {len(queries)} pacote/versão…")
        ids_por_chave = dict(zip(chaves, _osv_batch(queries)))
        todos = {i for ids in ids_por_chave.values() for i in ids}
        # só precisamos detalhar o que alguma atualização corrige
        corrigidos = set()
        for eco, fontes in por_host_fonte.values():
            for (src, cur, new) in fontes:
                corrigidos |= set(ids_por_chave.get((eco, src, cur), [])) - set(ids_por_chave.get((eco, src, new), []))
        log(f"OSV: {len(corrigidos)} registros corrigidos pelas atualizações pendentes (de {len(todos)} conhecidos)")
        detalhes = buscar_varios(con, corrigidos)
        for host, (eco, fontes) in por_host_fonte.items():
            for (src, cur, new), bins in fontes.items():
                for vid in set(ids_por_chave.get((eco, src, cur), [])) - set(ids_por_chave.get((eco, src, new), [])):
                    v = detalhes.get(vid) or {}
                    cvss, sev = _sev_registro(v)
                    for cve in _cves_do_registro(v) or {vid}:
                        a = achados.setdefault(host, {}).setdefault(cve, {
                            "fonte": "osv-" + eco.split(":")[0].lower(), "pacotes": set(), "cvss": None,
                            "sev": None, "resumo": (v.get("summary") or v.get("details") or "")[:160]})
                        a["pacotes"].update(bins)
                        a["cvss"] = max(filter(None, [a["cvss"], cvss]), default=None)
                        if PESO_SEV.get(sev, 0) > PESO_SEV.get(a["sev"], 0):
                            a["sev"] = sev

    # --- RHEL/Alma/Rocky via updateinfo coletado ---
    for r in rows:
        f = db.fatos(r)
        if f.get("pkg_mgr") not in ("dnf", "yum"):
            continue
        pend = [p["nome"] for p in con.execute("SELECT nome FROM pacotes WHERE host=?", (r["nome"],))]
        for a in con.execute("SELECT * FROM advisories WHERE host=? AND id LIKE 'CVE-%'", (r["nome"],)):
            sev = SEV_NORMAL.get(a["severidade"].split("/")[0].lower())
            bins = [n for n in pend if a["pacote"].startswith(n.rpartition(".")[0] + "-")]
            x = achados.setdefault(r["nome"], {}).setdefault(a["id"], {
                "fonte": "dnf", "pacotes": set(), "cvss": None, "sev": None, "resumo": ""})
            x["pacotes"].update(bins)
            if PESO_SEV.get(sev, 0) > PESO_SEV.get(x["sev"], 0):
                x["sev"] = sev

    # --- FreeBSD (e derivados com pkg) via pkg audit / VuXML coletado ---
    sem_correcao = {}   # host -> {cve: dict}: vulnerável, mas sem versão nova no repositório
    for r in rows:
        f = db.fatos(r)
        if f.get("pkg_mgr") != "pkg":
            continue
        pend = {p["nome"] for p in con.execute("SELECT nome FROM pacotes WHERE host=?", (r["nome"],))}
        for a in con.execute("SELECT * FROM advisories WHERE host=? AND id LIKE 'CVE-%'", (r["nome"],)):
            destino = achados if a["pacote"] in pend else sem_correcao
            x = destino.setdefault(r["nome"], {}).setdefault(a["id"], {
                "fonte": "vuxml", "pacotes": set(), "cvss": None, "sev": None, "resumo": ""})
            x["pacotes"].add(a["pacote"])

    # --- CVSS do Ubuntu para CVEs do Debian sem pontuação ---
    grupos = (achados, sem_correcao)
    sem_cvss = {c for g in grupos for h in g.values() for c, a in h.items() if a["cvss"] is None}
    if sem_cvss:
        ub = buscar_varios(con, {f"UBUNTU-{c}" for c in sem_cvss})
        for c in sem_cvss:
            reg = ub.get(f"UBUNTU-{c}") or {}
            cv, sv = _sev_registro(reg)
            for g in grupos:
                for h in g.values():
                    if c in h and h[c]["cvss"] is None:
                        h[c]["cvss"] = cv
                        h[c]["sev"] = h[c]["sev"] or sv
                        h[c]["resumo"] = h[c]["resumo"] or (reg.get("details") or reg.get("summary") or "")[:160]

    ep = epss(con, {c for g in grupos for h in g.values() for c in h})
    hosts_rodados = {r["nome"] for r in rows}
    con.execute(f"DELETE FROM vulns WHERE host IN ({','.join('?' * len(hosts_rodados))})", list(hosts_rodados))
    resumo = {}
    for corrigida, g in ((1, achados), (0, sem_correcao)):
        for host, cves in g.items():
            for cve, a in cves.items():
                k = cve in kevs
                pr = prioridade(k, a["cvss"], a["sev"], ep.get(cve), epss_alto)
                score = PESO[pr] * 10 + (a["cvss"] or 0) + (ep.get(cve) or 0)
                con.execute("INSERT OR REPLACE INTO vulns VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            (host, cve, cve, a["fonte"], " ".join(sorted(a["pacotes"])), pr, score,
                             a["cvss"], a["sev"], int(k), ep.get(cve), corrigida,
                             (kevs[cve]["nome"] if k else a["resumo"])))
                if corrigida:
                    resumo.setdefault(host, {}).setdefault(pr, 0)
                    resumo[host][pr] += 1
    # apk não marca o que é segurança: vale o que o OSV mostrou corrigir CVE
    for r in rows:
        if db.fatos(r).get("pkg_mgr") != "apk":
            continue
        bins = {b for c in achados.get(r["nome"], {}).values() for b in c["pacotes"]}
        con.execute("UPDATE pacotes SET seg=0 WHERE host=?", (r["nome"],))
        for b in bins:
            con.execute("UPDATE pacotes SET seg=1 WHERE host=? AND nome=?", (r["nome"], b))
        con.execute("UPDATE hosts SET n_seg=(SELECT COUNT(*) FROM pacotes WHERE host=? AND seg=1) WHERE nome=?",
                    (r["nome"], r["nome"]))
    con.commit()
    return resumo


PESO_SEV = {"low": 1, "medium": 2, "high": 3, "critical": 4}

_cache_mem = {}


def _osv_vuln_sem_con(vid):
    """Busca em thread (sem tocar no SQLite); o chamador grava no cache depois."""
    if vid in _cache_mem:
        return _cache_mem[vid]
    try:
        v = _http(f"{OSV}/vulns/{vid}") or {}
    except (urllib.error.URLError, TimeoutError):
        v = {}
    _cache_mem[vid] = v
    return v


def buscar_varios(con, ids):
    """Detalhes de vários registros OSV: cache do SQLite + download paralelo do que falta."""
    out, falta = {}, []
    for vid in ids:
        v = db.cache_get(con, f"osv:{vid}", 7 * 86400)
        if v is None:
            falta.append(vid)
        else:
            out[vid] = v
    with ThreadPoolExecutor(max_workers=8) as ex:
        for vid, v in zip(falta, ex.map(_osv_vuln_sem_con, falta)):
            out[vid] = v
            if v:
                db.cache_set(con, f"osv:{vid}", v)
    con.commit()
    return out


# ---------- checagem de uma CVE específica na frota ----------
CHECA_DEB = r"""
# entrada: linhas "fonte versão-corrigida|-"
while read -r src fix; do
  [ -z "$src" ] && continue
  dpkg-query -W -f='${source:Package}\t${Package}\t${source:Version}\t${db:Status-Abbrev}\n' 2>/dev/null |
  awk -F'\t' -v s="$src" '$1==s && $4 ~ /^ii/ {print $2"\t"$3}' | while IFS="$(printf '\t')" read -r bin ver; do
    if [ "$fix" = "-" ]; then echo "SEMFIX	$src	$bin	$ver"
    elif dpkg --compare-versions "$ver" lt "$fix"; then echo "VULN	$src	$bin	$ver	$fix"
    else echo "OK	$src	$bin	$ver	$fix"; fi
  done
done
echo END
"""


CHECA_APK = r"""
# entrada: linhas "origem versão-corrigida|-"  (mesma saída do CHECA_DEB)
while read -r src fix; do
  [ -z "$src" ] && continue
  awk -v s="$src" '/^P:/{p=substr($0,3)} /^V:/{v=substr($0,3)} /^o:/{if (substr($0,3)==s) print p"\t"v}' \
    /lib/apk/db/installed 2>/dev/null | while IFS="$(printf '\t')" read -r bin ver; do
    if [ "$fix" = "-" ]; then echo "SEMFIX	$src	$bin	$ver"
    elif [ "$(apk version -t "$ver" "$fix")" = "<" ]; then echo "VULN	$src	$bin	$ver	$fix"
    else echo "OK	$src	$bin	$ver	$fix"; fi
  done
done
echo END
"""

# FreeBSD: o VuXML (pkg audit) já diz se o pacote instalado é afetado pela CVE
CHECA_PKG = r"""
pkg audit -F >/dev/null 2>&1
pkg audit 2>/dev/null | awk -v c="$1" '
  / is vulnerable:$/ { p = $1; next }
  $1 == "CVE:" && $2 == c { print "VULN\t" p }
  /^$/ { p = "" }' | sort -u
echo END
"""


def afetados_osv(cve):
    """→ {ecossistema: [(fonte, versão-corrigida|None)]} e um registro para resumo."""
    out, base = {}, {}
    for prefixo in ("UBUNTU", "DEBIAN", "ALPINE"):
        v = _osv_vuln_sem_con(f"{prefixo}-{cve}") or {}
        if v:
            base = base or v
        for a in v.get("affected", []):
            eco, nome = a["package"]["ecosystem"], a["package"]["name"]
            fix = None
            for rg in a.get("ranges", []):
                for ev in rg.get("events", []):
                    fix = ev.get("fixed", fix)
            out.setdefault(eco, []).append((nome, fix))
    return out, base
