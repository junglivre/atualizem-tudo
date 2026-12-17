"""CLI do atualizem-tudo. Saída em texto para gente e --json para a skill."""
import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import VERSAO, apply, notify, check, collect, control, cves, db, discover, experts, plan, reboot, report, ssh
from .config import ConfigError, arquivo_config, carregar, dir_estado, selecionar
from .ssh import OPTS

RAIZ = Path(__file__).resolve().parent.parent
LOCAIS = {"configurar", "descobrir", "instalar-controle", "versao", "especialidade-nova",
          "adicionar", "remover", "definir"}   # nunca são repassados ao controle


def out(dados, a, texto=None):
    if getattr(a, "json", False):
        print(json.dumps(dados, ensure_ascii=False, indent=1, default=list))
    else:
        print(texto if texto is not None else dados)


# ---------------- configuração ----------------
def opcoes_exemplo():
    """Opções documentadas no config.example.toml → [(secao, chave, valor, explicacao)].
    Lê também as linhas comentadas (`# chave = …`, `# [secao]`); ignora [[host]]/[[grupo]]."""
    import re as _re
    out, secao = [], None
    for linha in (RAIZ / "config.example.toml").read_text().splitlines():
        m = _re.match(r"^#?\s*\[(\[)?([a-z_.]+)\]\]?\s*$", linha)
        if m:
            secao = None if m.group(1) or m.group(2).startswith("especialidades") else m.group(2)
            continue
        m = _re.match(r"^#?\s*([a-z_]+)\s*=\s*(.+?)(?:\s+#\s*(.*))?$", linha)
        if m and secao:
            out.append((secao, m.group(1), m.group(2).strip(), (m.group(3) or "").strip()))
    return out


def revisar_config(caminho):
    import tomllib
    d = tomllib.loads(Path(caminho).read_text())
    faltando = [o for o in opcoes_exemplo() if o[1] not in d.get(o[0], {})
                and not (o[0] == "avisos" and d.get("avisos"))]   # já tem canal: não oferece os outros
    resumo = {"hosts": len(d.get("host", [])), "grupos": len(d.get("grupo", [])),
              "ssh_config": bool(d.get("ssh_config", {}).get("usar"))}
    return resumo, faltando


def cmd_configurar(a):
    dst = arquivo_config()
    if dst.exists() and not a.forcar:
        resumo, faltando = revisar_config(dst)
        if a.json:
            return out({"config": str(dst), **resumo,
                        "faltando": [dict(zip(("secao", "chave", "exemplo", "explicacao"), o)) for o in faltando]}, a)
        print(f"Sua config já existe e foi mantida: {dst}\n"
              f"({resumo['hosts']} host(s) declarados, {resumo['grupos']} grupo(s)"
              f"{', ~/.ssh/config ligado' if resumo['ssh_config'] else ''}). Nada foi alterado.\n")
        if faltando:
            print("Opções que existem e a sua config não define (hoje vale o padrão):")
            sec = None
            for s, k, v, exp in faltando:
                if s != sec:
                    print(f"\n  [{s}]")
                    sec = s
                print(f"    {k} = {v}" + (f"   # {exp}" if exp else ""))
            print("\nPara definir: atualizem definir <secao>.<chave> <valor>   (mantém seus comentários)")
        else:
            print("A sua config já define todas as opções do exemplo.")
        print("Servidores: atualizem adicionar / remover.  Chave dedicada: atualizem chave criar.")
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        bak = dst.with_name(f"config.toml.bak-{time.strftime('%Y%m%d-%H%M%S')}")
        shutil.copy2(dst, bak)
        print(f"cópia da config antiga: {bak}")
    shutil.copy(RAIZ / "config.example.toml", dst)
    dst.chmod(0o600)
    print(f"config criada em {dst}\nPróximos passos: atualizem descobrir → atualizem adicionar → atualizem testar")


# ---------------- editar a config sem abrir o arquivo ----------------
def _destino(txt):
    """user@host:porta, ssh://user@host:porta ou só host → (usuario, endereco, porta)."""
    import re as _re
    m = _re.match(r"^(?:ssh://)?(?:([^@/]+)@)?(\[[^\]]+\]|[^:/]+)(?::(\d+))?/?$", txt)
    if not m:
        sys.exit(f"destino inválido: {txt} (use usuario@host:porta)")
    u, h, p = m.groups()
    return u, h.strip("[]"), int(p) if p else None


def _sincronizar(cfg):
    if cfg.remoto and os.environ.get(control.NO_CONTROLE) != "1":
        control.enviar_config(cfg)


def cmd_adicionar(a, cfg):
    from . import editar
    u, endereco, porta = _destino(a.destino or a.nome)
    campos = {"nome": a.nome, "endereco": None if endereco == a.nome else endereco,
              "porta": a.porta or porta, "usuario": a.usuario or u, "jump": a.jump, "grupo": a.grupo_,
              "notas": a.notas}
    if a.portas:
        campos["portas"] = [int(x) for x in a.portas.split(",")]
        campos.pop("porta")
    novo = editar.adicionar_host(cfg.caminho, campos, a.substituir)
    h = next(x for x in novo.hosts if x.nome == a.nome)
    print(f"{'atualizado' if a.substituir else 'adicionado'}: {h.nome} → {h.usuario + '@' if h.usuario else ''}"
          f"{h.destino}{':' + str(h.porta) if h.porta else ''}{' via ' + h.jump if h.jump else ''}"
          f"{' [' + h.grupo + ']' if h.grupo else ''}")
    _sincronizar(novo)
    if not a.sem_testar:
        return main(["testar", a.nome])


def cmd_remover(a, cfg):
    from . import editar
    for n in a.nomes:
        cfg = editar.remover_host(cfg.caminho, n)
        print(f"removido: {n}")
    _sincronizar(cfg)


def cmd_definir(a, cfg):
    from . import editar
    if "." not in a.chave:
        sys.exit("use secao.chave, por exemplo: politica.modo, ssh.so_chave, controle.remoto")
    secao, chave = a.chave.rsplit(".", 1)
    v = a.valor
    v = True if v == "true" else False if v == "false" else int(v) if v.lstrip("-").isdigit() else v
    cfg = editar.definir(cfg.caminho, secao, chave, v)
    print(f"[{secao}] {chave} = {editar._valor(v)}")
    _sincronizar(cfg)


# ---------------- chave SSH dedicada ----------------
CHAVE_PADRAO = "~/.config/atualizem-tudo/id_ed25519"


def cmd_chave(a, cfg):
    from . import editar
    import tomllib
    sshc = tomllib.loads(cfg.caminho.read_text()).get("ssh", {})
    caminho = sshc.get("chave") or None
    if a.acao == "criar":
        caminho = caminho or CHAVE_PADRAO
        gerar = (f"k={shlex.quote(caminho)}; k=$(eval echo $k); mkdir -p \"$(dirname \"$k\")\"; "
                 f"[ -f \"$k\" ] || ssh-keygen -q -t ed25519 -N '' -C \"atualizem-tudo@$(hostname)\" -f \"$k\"; "
                 f"chmod 600 \"$k\"; cat \"$k.pub\"")
        if cfg.remoto and os.environ.get(control.NO_CONTROLE) != "1":
            r = subprocess.run(["ssh", *OPTS, cfg.controle["remoto"], gerar], capture_output=True, text=True)
            onde = f"no servidor de controle ({cfg.controle['remoto']})"
        else:
            r = subprocess.run(["sh", "-c", gerar], capture_output=True, text=True)
            onde = "nesta máquina"
        if r.returncode != 0 or not r.stdout.startswith("ssh-"):
            sys.exit(f"não consegui criar a chave: {r.stderr.strip()[-300:]}")
        cfg = editar.definir(cfg.caminho, "ssh", "chave", caminho)
        _sincronizar(cfg)
        print(f"chave dedicada {onde}: {caminho}\n(a parte privada não sai de lá)\n\n{r.stdout.strip()}\n")
        print("Próximo passo: `atualizem chave instalar` coloca essa chave pública nos servidores,\n"
              "usando o acesso que já funciona hoje. Depois, `atualizem definir ssh.so_chave true`\n"
              "faz a ferramenta usar só ela.")
        return
    if not caminho:
        sys.exit("nenhuma chave dedicada na config. Crie com: atualizem chave criar")
    pub = Path(os.path.expanduser(caminho) + ".pub")
    if not pub.exists():
        sys.exit(f"não achei {pub} aqui. Rode `atualizem chave criar`.")
    linha = pub.read_text().strip()
    if a.acao == "mostrar":
        print(linha)
        return
    hs = selecionar(cfg, a.hosts, a.grupo)
    if not hs:
        sys.exit("nenhum host selecionado")
    corpo = linha.split()[1]
    inst = ("umask 077; mkdir -p ~/.ssh; touch ~/.ssh/authorized_keys; "
            f"grep -q {shlex.quote(corpo)} ~/.ssh/authorized_keys && echo JA || "
            f"{{ echo {shlex.quote(linha)} >> ~/.ssh/authorized_keys && echo OK; }}")
    import dataclasses
    falhas = 0
    for h in hs:
        if h.local:
            print(f"local  {h.nome}: roda sem SSH")
            continue
        rc, out, err = ssh.rodar(h, inst, timeout=40, sem_chave=True)
        if "OK" not in out and "JA" not in out:
            falhas += 1
            print(f"FALHA  {h.nome}: {ssh.ultima_linha(err, rc)}")
            continue
        so = dataclasses.replace(h, so_chave=True)
        rc2, out2, err2 = ssh.rodar(so, "echo OK", timeout=40)
        ok = "OK" in out2
        falhas += not ok
        print(f"{'ok    ' if ok else 'FALHA '} {h.nome}: {'instalada' if 'OK' in out else 'já estava'}"
              f"{'' if ok else ' — mas o login só com ela falhou: ' + ssh.ultima_linha(err2, rc2)}")
    print(f"\n{len(hs) - falhas}/{len(hs)} aceitam a chave dedicada.")
    if not falhas and not sshc.get("so_chave"):
        print("Todos aceitam. Para usar só ela: atualizem definir ssh.so_chave true")
    return 1 if falhas else 0


def cmd_descobrir(a):
    c = discover.descobrir()
    if a.json:
        return out(c, a)
    print(f"{'alvo':40} {'fontes':34} {'portas':10} {'usuário':10} vezes")
    for x in c:
        print(f"{x['alvo'][:40]:40} {','.join(x['fontes'])[:34]:34} {','.join(map(str, x['portas'])) or '-':10} "
              f"{','.join(x['usuarios'])[:10] or '-':10} {x['vezes'] or ''}")
    print(f"\n{len(c)} candidato(s). Nada foi contatado; `atualizem testar` confirma o acesso.")


def cmd_hosts(a, cfg):
    hs = selecionar(cfg, a.hosts)
    dados = [{"nome": h.nome, "origem": h.origem, "destino": h.destino, "grupo": h.grupo,
              "acesso": ssh.resolver(h) if a.resolver else {}, "modo": h.modo, "upgrade": h.upgrade,
              "reboot": h.reboot, "protegido": h.protegido, "desativado": h.desativado} for h in cfg.hosts
             if h in hs or h.desativado]
    if a.json:
        return out(dados, a)
    print(f"controle: {cfg.controle['onde']}{' → ' + cfg.controle.get('remoto', '') if cfg.remoto else ''}  |  "
          f"config: {cfg.caminho}")
    print(f"{'host':28} {'origem':10} {'grupo':12} {'modo':10} {'upgrade':8} {'reboot':9} obs")
    for d in dados:
        obs = "PROTEGIDO " if d["protegido"] else ""
        obs += f"desativado: {d['desativado']}" if d["desativado"] else ""
        if d["acesso"]:
            obs += f"{d['acesso'].get('user', '')}@{d['acesso'].get('hostname', '')}:{d['acesso'].get('port', '')}"
        print(f"{d['nome'][:28]:28} {d['origem']:10} {d['grupo'][:12] or '-':12} {d['modo']:10} {d['upgrade']:8} "
              f"{d['reboot']:9} {obs}")


def cmd_testar(a, cfg):
    hs = selecionar(cfg, a.hosts, a.grupo)
    script = ('id -u; . /etc/os-release 2>/dev/null || . /usr/local/etc/os-release 2>/dev/null; '
              'echo "${PRETTY_NAME:-$(uname -sr)}"; '
              'if [ "$(id -u)" -eq 0 ] || sudo -n true 2>/dev/null || doas -n true 2>/dev/null; '
              'then echo root-ok; else echo sem-root; fi')
    from concurrent.futures import ThreadPoolExecutor

    def um(h):
        for porta in (h.portas or [None]):
            rc, o, e = ssh.rodar(h, script, timeout=25, porta=porta)
            if rc == 0:
                linhas = o.strip().splitlines()
                return {"host": h.nome, "ok": linhas[-1] == "root-ok", "so": linhas[1] if len(linhas) > 1 else "?",
                        "porta": porta, "erro": "" if linhas[-1] == "root-ok" else "sem root nem sudo/doas sem senha"}
            ultimo = ssh.ultima_linha(e, rc)
        return {"host": h.nome, "ok": False, "so": "", "porta": None, "erro": ultimo}

    with ThreadPoolExecutor(max_workers=8) as ex:
        res = list(ex.map(um, hs))
    if a.json:
        return out(res, a)
    for r in res:
        print(f"{'OK  ' if r['ok'] else 'FALHA'} {r['host']:28} {r['so'] or r['erro']}")
    ok = sum(r["ok"] for r in res)
    print(f"\n{ok}/{len(res)} acessíveis com root.")
    return 0 if ok == len(res) else 1


# ---------------- estado ----------------
def cmd_coletar(a, cfg):
    con = db.conectar()
    db.sincronizar(con, cfg.hosts)
    hs = selecionar(cfg, a.hosts, a.grupo)
    ok = falha = 0
    res = []
    for h, r, erro in collect.coletar_todos(hs, cfg.politica["paralelo"], cfg.experts):
        if erro:
            falha += 1
            db.salvar_erro(con, h.nome, erro)
            res.append({"host": h.nome, "ok": False, "erro": erro})
            if not a.json:
                print(f"FALHA  {h.nome}: {erro}", flush=True)
            continue
        fatos, pacs, stacks, advs, porta = r
        db.salvar_coleta(con, h.nome, fatos, pacs, stacks, advs, porta)
        ok += 1
        sec = sum(1 for p in pacs if p["seg"])
        res.append({"host": h.nome, "ok": True, "so": fatos.get("os_name"), "updates": len(pacs), "seguranca": sec,
                    "repo_falhou": fatos.get("repo_falhou", ""),
                    "reboot": fatos.get("reboot_required") == "1", "stacks": [s["nome"] for s in stacks]})
        if not a.json:
            print(f"ok     {h.nome}: {fatos.get('os_name', '?')} | {len(pacs)} updates ({sec} seg)"
                  f"{' | reboot pendente' if fatos.get('reboot_required') == '1' else ''}"
                  f"{' | REPOSITÓRIO COM ERRO: ' + fatos['repo_falhou'] if fatos.get('repo_falhou') else ''}", flush=True)
    if a.json:
        out(res, a)
    else:
        print(f"{ok} ok, {falha} falha(s)")
    return 1 if falha and not ok else 0


def cmd_vulns(a, cfg):
    con = db.conectar()
    hs = selecionar(cfg, a.hosts, a.grupo)
    log = (lambda m: print(m, file=sys.stderr)) if a.json else print
    cves.analisar(con, cfg, {h.nome for h in hs}, log=log)
    ordem = cves.ORDEM[:cves.ORDEM.index(a.min) + 1]
    q = f"SELECT * FROM vulns WHERE prioridade IN ({','.join('?' * len(ordem))}) ORDER BY score DESC"
    rows = [dict(r) for r in con.execute(q, ordem) if r["host"] in {h.nome for h in hs}]
    if a.json:
        return out(rows, a)
    por_host = {}
    for r in rows:
        por_host.setdefault(r["host"], []).append(r)
    if not por_host:
        print(f"Nenhuma CVE de prioridade ≥ {a.min} corrigível nos hosts coletados.")
    for host, vs in sorted(por_host.items(), key=lambda x: -x[1][0]["score"]):
        cont = {p: sum(1 for v in vs if v["prioridade"] == p) for p in cves.ORDEM}
        print(f"\n## {host}  " + "  ".join(f"{p}={n}" for p, n in cont.items() if n))
        for v in vs[:a.limite]:
            print(f"  {v['prioridade']:8} {v['cve']:18} {'KEV ' if v['kev'] else ''}"
                  f"{'CVSS ' + str(v['cvss']) + ' ' if v['cvss'] else ''}"
                  f"{'EPSS ' + format(v['epss'], '.0%') + ' ' if v['epss'] else ''}"
                  f"[{v['pacotes'][:40]}] {'SEM CORREÇÃO NO REPOSITÓRIO — mitigar. ' if not v['corrigida'] else ''}"
                  f"{v['resumo'][:60]}")
        if len(vs) > a.limite:
            print(f"  … +{len(vs) - a.limite}")
    erros = [r for r in con.execute("SELECT nome, erro FROM hosts WHERE erro IS NOT NULL")
             if r["nome"] in {h.nome for h in hs}]
    for r in erros:
        print(f"\n(sem dados recentes de {r['nome']}: {r['erro']})")


def cmd_cve(a, cfg):
    con = db.conectar()
    hs = selecionar(cfg, a.hosts, a.grupo)
    ids, avisos = cves.extrair_cves(a.cve, buscar=not a.sem_buscar)
    if not ids:
        if a.json:
            return out({"cves": [], "avisos": avisos}, a)
        sys.exit("nenhuma CVE encontrada:\n  " + "\n  ".join(avisos))
    res = [check.checar(con, cfg, hs, c) for c in ids]
    if a.json:
        return out({"cves": res, "avisos": avisos} if avisos else res, a)
    for x in avisos:
        print(f"[!] {x}")
    for r in res:
        print(f"## {r['cve']}  {'KEV (explorada de fato) ' if r['kev'] else ''}"
              f"{'CVSS ' + str(r['cvss']) + ' ' if r['cvss'] else ''}"
              f"{'EPSS ' + format(r['epss'], '.1%') if r['epss'] else ''}")
        if r["resumo"]:
            print(f"   {r['resumo'][:200]}")
        if not r["ecossistemas"]:
            print("   sem registro no OSV para Debian/Ubuntu (pode ser de painel/app: confira pela web)")
        for h in sorted(r["hosts"], key=lambda x: x["status"]):
            print(f"   {h['status']:26} {h['host']:28} {h.get('detalhe', '')}")


def cmd_stacks(a, cfg):
    con = db.conectar()
    hs = {h.nome for h in selecionar(cfg, a.hosts, a.grupo)}
    rows = [dict(r) for r in con.execute("SELECT * FROM stacks ORDER BY nome, host") if r["host"] in hs]
    pend = {}   # linhas do `checar` das especialidades: "nome: texto"
    for r in con.execute("SELECT nome, fatos FROM hosts"):
        for x in db.fatos(r).get("stack_pendente", []) if r["nome"] in hs else []:
            n, _, t = x.partition(": ")
            pend.setdefault((r["nome"], n), []).append(t)
    for r in rows:
        r["especialidade"] = r["nome"] in cfg.experts
        r["atualizacao"] = pend.get((r["host"], r["nome"]), [])
    if a.json:
        return out(rows, a)
    por = {}
    for r in rows:
        por.setdefault(r["nome"], []).append(f"{r['host']} ({r['versao']})"
                                             + (" ⬆ " + "; ".join(r["atualizacao"]) if r["atualizacao"] else ""))
    for n, hs_ in sorted(por.items()):
        marca = "*" if n in cfg.experts else " "
        print(f"{marca}{n:19} {len(hs_):3}  {', '.join(hs_)[:150]}")
    print("\n* = tem especialidade (atualizem especialidades). ⬆ = atualização da stack disponível.")


# ---------------- ação ----------------
def cmd_plano(a, cfg):
    con = db.conectar()
    hs = selecionar(cfg, a.hosts, a.grupo)
    p = plan.montar(con, hs, cfg.experts, a.modo)
    if a.json:
        return out(p, a)
    print(plan.texto(p, con))


def cmd_aplicar(a, cfg):
    con = db.conectar()
    p = plan.carregar()
    if time.time() - p["criado_em"] > 6 * 3600:
        sys.exit("o plano tem mais de 6h; rode `atualizem coletar && atualizem vulns && atualizem plano` de novo")
    ondas = {1, 2, 3} if a.onda == "todas" else {int(x) for x in a.onda.split(",")}
    por_nome = {h.nome: h for h in cfg.hosts}
    itens = [i for i in p["itens"] if i["onda"] in ondas]
    if a.hosts:
        import fnmatch
        itens = [i for i in itens if any(fnmatch.fnmatchcase(i["host"], x) for x in a.hosts)]
    escolhidos = []
    for i in itens:
        h = por_nome.get(i["host"])
        if not h:
            continue
        if h.protegido and not (a.incluir_protegidos and a.hosts):
            continue
        if i["auto"] or a.incluir_confirmar:
            if a.exclude:
                i["exclude"] = a.exclude
            if a.hosts_pin:
                i["hosts_pin"] = a.hosts_pin
            escolhidos.append(i)
    if not escolhidos:
        print("nada a aplicar com esses filtros (itens CONFIRMAR exigem --incluir-confirmar).")
        return 0
    # onda menor primeiro (CVE mais grave primeiro)
    escolhidos.sort(key=lambda i: (i["onda"], i["hipervisor"]))
    log = (lambda m: print(m, file=sys.stderr, flush=True)) if a.json else (lambda m: print(m, flush=True))
    res = []
    for onda in sorted({i["onda"] for i in escolhidos}):
        log(f"\n######## Onda {onda}: {plan.NOME_ONDA[onda]}")
        r = apply.aplicar_lote(con, por_nome, [i for i in escolhidos if i["onda"] == onda],
                                 cfg.politica["paralelo"], a.simular, log, cfg.experts)
        res += r
        if any(x["status"] in ("erro", "falhou-verificacao") for x in r) and not a.simular and not a.seguir:
            log("parando entre ondas: houve falha. Use --seguir para continuar mesmo assim.")
            break
    for r in res:
        r.pop("item", None)
    if a.json:
        out(res, a)
    else:
        bons = sum(1 for r in res if r["status"] in ("ok", "simulado"))
        print(f"\n{bons}/{len(res)} ok. Detalhes: atualizem relatorio")
    return 0 if all(r["status"] in ("ok", "simulado", "bloqueado") for r in res) else 1


def cmd_reiniciar(a, cfg):
    con = db.conectar()
    hs = selecionar(cfg, a.hosts)
    res = []
    for h in hs:
        r = con.execute("SELECT porta_ok FROM hosts WHERE nome=?", (h.nome,)).fetchone()
        hip = plan.eh_hipervisor(con, h.nome, cfg.experts)
        if h.reboot == "nunca" and not a.forcar:
            res.append({"host": h.nome, "status": "recusado", "detalhe": "política reboot = nunca (use --forcar)"})
            continue
        try:
            x = reboot.reiniciar(h, r["porta_ok"] if r else None, hip, a.hipervisor,
                                    log=lambda m: print(m, file=sys.stderr if a.json else sys.stdout, flush=True))
        except apply.AplicarErro as e:
            x = {"host": h.nome, "status": "erro", "detalhe": str(e)}
        db.registrar(con, h.nome, "reboot", x["status"], x.get("detalhe", "") or
                     f"{x.get('kernel_antes')} → {x.get('kernel_depois')}")
        res.append(x)
        if not a.json:
            print(f"   → {x['status'].upper()} {x.get('kernel_antes', '')} → {x.get('kernel_depois', '')} {x.get('detalhe', '')}")
        if x["status"] != "ok":
            break
    if a.json:
        out(res, a)


def cmd_relatorio(a, cfg):
    con = db.conectar()
    hs = selecionar(cfg, a.hosts, a.grupo)
    d = report.dados(con, hs, a.horas)
    txt = report.markdown(d, a.top, a.titulo)
    if a.saida:
        arq = Path(a.saida).expanduser()
    else:
        pasta = dir_estado() / "reports"
        pasta.mkdir(exist_ok=True)
        arq = pasta / time.strftime("%Y-%m-%d-%H%M.md")
    arq.write_text(txt)
    if a.json:
        return out({**d, "arquivo": str(arq), "markdown": txt}, a)
    print(txt + f"\n(salvo em {arq})")


def cmd_vigiar(a, cfg):
    """Para o timer: coleta, analisa, avisa CVE urgente/crítica NOVA; com --aplicar segue a política."""
    con = db.conectar()
    db.sincronizar(con, cfg.hosts)
    hs = selecionar(cfg)
    for h, r, erro in collect.coletar_todos(hs, cfg.politica["paralelo"], cfg.experts):
        if erro:
            db.salvar_erro(con, h.nome, erro)
        else:
            db.salvar_coleta(con, h.nome, *r)
    cves.analisar(con, cfg, log=lambda m: None)
    graves = con.execute("SELECT host, cve, prioridade FROM vulns WHERE prioridade IN ('urgente','critica')").fetchall()
    ja = set(db.cache_get(con, "avisados", 10 ** 9) or [])
    novos = [g for g in graves if f"{g['host']}|{g['cve']}" not in ja]
    if novos and cfg.avisos:
        titulo, texto = report.aviso(con, novos)
        for canal, ok, erro in notify.enviar(cfg.avisos, titulo, texto):
            if not ok:
                print(f"aviso {canal} FALHOU: {erro}", file=sys.stderr)
    db.cache_set(con, "avisados", sorted(ja | {f"{g['host']}|{g['cve']}" for g in graves}))
    con.commit()
    p = plan.montar(con, hs, cfg.experts, None)
    print(plan.texto(p, con))
    if a.aplicar:
        args = argparse.Namespace(onda="todas", hosts=None, simular=False, incluir_confirmar=False,
                                  incluir_protegidos=False, exclude="", hosts_pin="", seguir=False, json=False)
        return cmd_aplicar(args, cfg)


def cmd_avisar(a, cfg):
    """Manda (ou só mostra) um aviso no formato real, com as CVEs graves atuais da frota."""
    con = db.conectar()
    graves = con.execute("SELECT host, cve FROM vulns WHERE prioridade IN ('urgente','critica')").fetchall()
    if graves:
        titulo, texto = report.aviso(con, graves, maximo=a.maximo)
        titulo = "[teste] " + titulo
    else:
        titulo, texto = "[teste] atualizem-tudo", "Nenhuma CVE grave na frota agora. Se você está lendo isso, os avisos funcionam."
    if a.so_mostrar:
        print(f"{titulo}\n\n{texto}")
        return
    if not cfg.avisos:
        sys.exit("nenhum canal em [avisos] na config")
    for canal, ok, erro in notify.enviar(cfg.avisos, titulo, texto):
        print(f"{canal}: {'ok' if ok else 'FALHOU ' + erro}")


def cmd_telegram_chats(a, cfg):
    tg = (cfg.avisos or {}).get("telegram") or {}
    try:
        chats = notify.telegram_chats(tg.get("token", "env:AT_TELEGRAM_TOKEN"))
    except Exception as e:  # noqa: BLE001
        sys.exit(f"telegram: {e}")
    if not chats:
        print("nenhuma conversa ainda. Mande /start para o bot (ou adicione-o ao grupo) e rode de novo.")
    for cid, tipo, nome in chats:
        print(f"{cid}\t{tipo}\t{nome}")
    if chats:
        print(f"\nPara usar: atualizem definir avisos.telegram.chat_id {chats[-1][0]}")


def cmd_instalar(a, cfg):
    if not cfg.remoto:
        sys.exit("[controle] onde = 'local': nada a instalar remotamente")
    control.instalar(cfg)


def cmd_agendar(a, cfg):
    control.agendar(a.quando, a.aplicar)


def cmd_especialidades(a, cfg):
    con = db.conectar()
    tem = {}
    for r in con.execute("SELECT host, nome, versao FROM stacks"):
        tem.setdefault(r["nome"], []).append(f"{r['host']} ({r['versao']})")
    dados = [{"nome": e.nome, "tipo": e.tipo, "descricao": e.descricao, "atualiza": bool(e.atualizar),
              "confirmar": e.confirmar, "opcoes": e.opcoes, "pasta": str(e.pasta),
              "notas": str(e.pasta / "NOTES.md"), "palavras_cve": e.palavras_cve, "hosts": tem.get(e.nome, [])}
             for e in cfg.experts.values()]
    if a.json:
        return out(dados, a)
    for d in dados:
        print(f"{d['nome']:18} {d['tipo']:11} {'atualiza' if d['atualiza'] else 'só notas':9} "
              f"{len(d['hosts']):3} host(s)  {d['descricao']}")
        if d["opcoes"]:
            print(f"{'':18} opções: {d['opcoes']}")
    print("\nAdicionar: atualizem especialidade-nova <nome>  (ou uma pasta em ~/.config/atualizem-tudo/experts/)")


MODELO = """# Especialidade: {nome}
# Referência: references/experts.md. Todos os comandos rodam como root no servidor, em sh.
nome = "{nome}"
descricao = "O que é essa stack"
tipo = "app"                    # painel | hipervisor | app | plataforma
detectar = "command -v {nome}"  # sai 0 = a stack existe neste host
versao = "{nome} --version"     # 1ª linha vira a versão no inventário
# checar = ""                   # SÓ LEITURA: imprime algo se houver atualização da stack
# atualizar = ""                # vazio = só conhecimento (NOTES.md), sem ação
# verificar = ""                # depois de atualizar; código != 0 = falhou
quando = "depois-do-so"         # depois-do-so | antes-do-so
confirmar = false               # true = pede confirmação até no modo tudo
um_por_vez = false              # true = nunca em paralelo com outros hosts
# upgrade_so = "completo"       # força dist-upgrade no host (ex.: Proxmox)
palavras_cve = ["{nome}"]       # termos para a skill buscar CVEs novas na web
timeout_min = 60
# documentacao = "https://…"

[opcoes]                        # valores usados como {{{{opcao}}}} nos comandos; o usuário troca em
                                # [especialidades.{nome}] na config
"""


def cmd_especialidade_nova(a, cfg):
    import re as _re
    if not _re.match(r"^[a-z0-9][a-z0-9-]*$", a.nome):
        sys.exit("nome só com minúsculas, números e hífen")
    from .config import dir_config
    d = dir_config() / "experts" / a.nome
    if d.exists():
        sys.exit(f"já existe: {d}")
    d.mkdir(parents=True)
    (d / "expert.toml").write_text(MODELO.format(nome=a.nome))
    (d / "NOTES.md").write_text(f"# {a.nome}\n\n## Como atualizar com segurança\n\n## Riscos e pegadinhas\n\n"
                                f"## Onde acompanhar CVEs\n")
    print(f"criada em {d}\nEdite expert.toml e NOTES.md; confira com: atualizem especialidades && atualizem coletar <host>")


# ---------------- argparse ----------------
def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    ap = argparse.ArgumentParser(prog="atualizem", description="atualizem-tudo: CVE primeiro, depois o resto.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def p(nome, fn, ajuda, hosts=True, grupo=True, json_=True):
        x = sub.add_parser(nome, help=ajuda)
        if hosts:
            x.add_argument("hosts", nargs="*", help="nomes ou globs (padrão: todos)")
        if grupo:
            x.add_argument("--grupo", action="append")
        if json_:
            x.add_argument("--json", action="store_true")
        x.set_defaults(fn=fn)
        return x

    x = p("configurar", cmd_configurar, "cria a config; se já existe, só revisa (mostra opções novas)", False, False)
    x.add_argument("--forcar", action="store_true", help="recria do exemplo (guarda cópia da antiga)")
    x = p("adicionar", cmd_adicionar, "adiciona um servidor à config (e já testa)", False, False, False)
    x.add_argument("nome")
    x.add_argument("destino", nargs="?", help="usuario@host:porta (padrão: o próprio nome, ex. alias do ssh_config)")
    x.add_argument("--porta", type=int)
    x.add_argument("--portas", help="várias portas a tentar, ex. 22,2222")
    x.add_argument("--usuario")
    x.add_argument("--jump", help="salto: usuario@bastion:porta")
    x.add_argument("--grupo", dest="grupo_")
    x.add_argument("--notas")
    x.add_argument("--substituir", action="store_true", help="troca um host que já existe")
    x.add_argument("--sem-testar", action="store_true")
    x = p("remover", cmd_remover, "tira servidores da config", False, False, False)
    x.add_argument("nomes", nargs="+")
    x = p("definir", cmd_definir, "muda uma opção da config: secao.chave valor", False, False, False)
    x.add_argument("chave", help="ex.: politica.modo, politica.reboot, ssh.so_chave, controle.remoto")
    x.add_argument("valor")
    x = sub.add_parser("chave", help="chave SSH dedicada da ferramenta: criar | instalar | mostrar")
    x.add_argument("acao", choices=["criar", "instalar", "mostrar"])
    x.add_argument("hosts", nargs="*", help="instalar: nomes ou globs (padrão: todos)")
    x.add_argument("--grupo", action="append")
    x.set_defaults(fn=cmd_chave)
    p("descobrir", cmd_descobrir, "lista candidatos (ssh_config, known_hosts, histórico, Tailscale, NetBird)", False, False)
    x = p("hosts", cmd_hosts, "hosts da config com grupo e política", grupo=False)
    x.add_argument("--resolver", action="store_true", help="mostra usuário@host:porta via ssh -G")
    p("testar", cmd_testar, "testa SSH + root/sudo em cada host")
    p("coletar", cmd_coletar, "coleta SO, stacks e updates pendentes (só leitura)")
    x = p("vulns", cmd_vulns, "CVEs corrigíveis por host, por prioridade (OSV, dnf, KEV, EPSS)")
    x.add_argument("--min", choices=cves.ORDEM, default="alta")
    x.add_argument("--limite", type=int, default=8)
    x = p("cve", cmd_cve, "essa CVE pega quem? (ao vivo) — aceita ID, link ou texto", hosts=False)
    x.add_argument("cve", nargs="+", help="CVE-AAAA-NNNN, link (NVD, notícia, boletim) ou texto")
    x.add_argument("--sem-buscar", action="store_true", help="não baixar links sem CVE no endereço")
    x.add_argument("--hosts", nargs="*")
    p("stacks", cmd_stacks, "stacks/painéis detectados (para buscar CVE de painel na web)")
    x = p("plano", cmd_plano, "monta o plano em ondas")
    x.add_argument("--modo", choices=["relatorio", "criticas", "tudo"], help="vence o modo da config")
    x = p("aplicar", cmd_aplicar, "aplica o plano", hosts=False, grupo=False)
    x.add_argument("--onda", default="1", help="1 | 2 | 3 | 1,2 | todas")
    x.add_argument("--hosts", nargs="*")
    x.add_argument("--simular", action="store_true", help="só preflight")
    x.add_argument("--incluir-confirmar", action="store_true", help="inclui itens CONFIRMAR (você confirmou)")
    x.add_argument("--incluir-protegidos", action="store_true", help="só junto com --hosts nomeando o host")
    x.add_argument("--seguir", action="store_true", help="segue para a próxima onda mesmo com falha")
    x.add_argument("--exclude", default="", help="dnf: pacote a segurar")
    x.add_argument("--hosts-pin", default="", help="nome=ip no /etc/hosts só durante a execução")
    x = p("reiniciar", cmd_reiniciar, "reboot controlado, um por vez", grupo=False)
    x.add_argument("--hipervisor", action="store_true", help="permite reiniciar hipervisor (derruba VMs)")
    x.add_argument("--forcar", action="store_true", help="ignora reboot = nunca da política")
    x = p("relatorio", cmd_relatorio, "relatório de segurança da frota (Markdown)")
    x.add_argument("--horas", type=int, default=24, help="janela das execuções listadas")
    x.add_argument("--top", type=int, default=15, help="quantas CVEs graves listar")
    x.add_argument("--titulo", default="Relatório de segurança da frota")
    x.add_argument("--saida", help="arquivo .md (padrão: pasta de estado/reports/)")
    x = p("vigiar", cmd_vigiar, "coleta + análise + aviso (para o timer)", False, False, False)
    x.add_argument("--aplicar", action="store_true", help="aplica as ondas automáticas da política")
    x = p("avisar-teste", cmd_avisar, "manda um aviso de teste no formato real (CVEs graves atuais)", False, False, False)
    x.add_argument("--so-mostrar", action="store_true", help="só imprime a mensagem, não envia")
    x.add_argument("--maximo", type=int, default=5, help="quantas CVEs no teste")
    p("telegram-chats", cmd_telegram_chats, "lista as conversas do bot (para achar o chat_id)", False, False, False)
    p("instalar-controle", cmd_instalar, "envia motor e config ao servidor de controle remoto", False, False, False)
    x = p("agendar", cmd_agendar, "timer systemd do vigiar", False, False, False)
    x.add_argument("--quando", default="*-*-* 06:00:00")
    x.add_argument("--aplicar", action="store_true")
    p("especialidades", cmd_especialidades, "o que a ferramenta sabe atualizar (experts/)", False, False)
    x = p("especialidade-nova", cmd_especialidade_nova, "cria uma especialidade a partir do modelo", False, False, False)
    x.add_argument("nome")
    p("versao", lambda a: print(VERSAO), "versão", False, False, False)

    a = ap.parse_args(argv)
    if a.cmd in ("configurar", "descobrir", "versao"):
        return a.fn(a) or 0
    try:
        cfg = carregar()
        cfg.experts = experts.carregar(cfg.especialidades)
    except ConfigError as e:
        sys.exit(f"config: {e}")
    if a.cmd not in LOCAIS and not (a.cmd == "chave" and a.acao == "criar") and control.deve_encaminhar(cfg):
        return control.encaminhar(cfg, argv)
    try:
        return a.fn(a, cfg) or 0
    except ConfigError as e:
        sys.exit(str(e))
    except KeyboardInterrupt:
        return 130
