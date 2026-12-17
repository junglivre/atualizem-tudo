"""Aplicação controlada: preflight → atualização em segundo plano no alvo → verificação.

Regras fixas (não configuráveis):
- qualquer bloqueio do preflight pula o host (nada é alterado);
- NUNCA cria snapshot de VM/CT (snapshot cresce a cada escrita e já encheu disco de hipervisor);
  o ponto de retorno é o backup que você já tem;
- NUNCA reinicia a máquina aqui (isso é `atualizem reiniciar`, conforme a política);
- NUNCA desfaz sozinho: se a verificação falhar, para e avisa;
- canário: o primeiro host de cada lote roda sozinho; se falhar, o lote para;
- hipervisores rodam um por vez.
"""
import re
import shlex
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from . import db, experts as experts_mod, ssh

REMOTO = Path(__file__).resolve().parent.parent / "remote"


class AplicarErro(Exception):
    pass


def estado(texto):
    st = {"k": {}, "bloqueio": [], "aviso": [], "falhas": set(), "portas": set(), "http": {},
          "containers": set(), "guests": set(), "fim": False}
    for linha in texto.splitlines():
        p = linha.split("\t")
        t = p[0]
        if t == "K" and len(p) >= 3:
            st["k"][p[1]] = p[2]
        elif t == "B" and len(p) >= 2:
            st["bloqueio"].append(p[1])
        elif t == "W" and len(p) >= 2:
            st["aviso"].append(p[1])
        elif t == "F" and len(p) >= 2:
            st["falhas"].add(p[1])
        elif t == "L" and len(p) >= 2:
            st["portas"].add(p[1])
        elif t == "H" and len(p) >= 3:
            st["http"][p[1]] = p[2]
        elif t == "C" and len(p) >= 2:
            st["containers"].add(p[1])
        elif t == "V" and len(p) >= 2:
            st["guests"].add(p[1])
        elif t == "END":
            st["fim"] = True
    return st


def comparar(pre, pos):
    """Problemas (lista vazia = ok) entre o estado de antes e o de depois."""
    probs = list(pos["bloqueio"])
    if n := pos["falhas"] - pre["falhas"]:
        probs.append("units com falha novas: " + ", ".join(sorted(n)))
    if n := pre["portas"] - pos["portas"]:
        probs.append("portas que pararam de escutar: " + ",".join(sorted(n, key=lambda x: int(x) if x.isdigit() else 0)))
    for porta, cod in pre["http"].items():
        depois = pos["http"].get(porta, "")
        if cod[:1] in "234" and cod and depois[:1] not in ("2", "3", "4"):
            probs.append(f"HTTP {porta}: {cod} → {depois or 'sem resposta'}")
    if n := pre["containers"] - pos["containers"]:
        probs.append("containers que pararam: " + ", ".join(sorted(n)))
    if n := pre["guests"] - pos["guests"]:
        probs.append("VMs/CTs que pararam: " + ", ".join(sorted(n)))
    return probs


def _check(h, porta, modo, upg="upgrade", pacotes=None, timeout=240):
    envs = {"AT_MODO": modo, "AT_UPG": upg, "AT_PACOTES": " ".join(pacotes or [])}
    rc, out, err = ssh.rodar(h, ssh.como_root(envs), stdin=(REMOTO / "preflight.sh").read_text(),
                             timeout=timeout, porta=porta)
    if rc != 0 and "END" not in out:
        raise AplicarErro(f"{'preflight' if modo == 'pre' else 'verificação'} não executou: {ssh.ultima_linha(err, rc)}")
    st = estado(out)
    if not st["fim"]:
        raise AplicarErro("saída truncada")
    return st


def script_upgrade(experts, nomes):
    """upgrade.sh com os blocos das especialidades presentes no host."""
    presentes = {n: e for n, e in experts.items() if n in nomes}
    s = (REMOTO / "upgrade.sh").read_text()
    for marca, quando in (("ANTES", "antes-do-so"), ("DEPOIS", "depois-do-so")):
        s = re.sub(rf"^# @@ESPECIALIDADES_{marca}@@.*$",
                   lambda m, q=quando: experts_mod.bloco_atualizar(presentes, q), s, flags=re.M)
    return s


def _rodar_upgrade(h, porta, item, log, experts=None, max_min=90):
    unit = "atualizem-" + time.strftime("%Y%m%d%H%M%S")
    logf = f"/var/log/{unit}.log"
    rc, _, err = ssh.rodar(h, ssh.como_root({}, "sh -c 'cat > /root/.atualizem-upgrade.sh && chmod 700 /root/.atualizem-upgrade.sh'"),
                           stdin=script_upgrade(experts or {}, item.get("especialidades", [])), porta=porta)
    if rc != 0:
        raise AplicarErro(f"não consegui enviar o script: {ssh.ultima_linha(err, rc)}")
    envs = {"AT_UPG": item["upgrade"], "AT_PACOTES": " ".join(item["pacotes"]),
            "AT_STACKS": "1" if item.get("stacks") else "0", "AT_SERVICOS": item.get("servicos", "listar"),
            "AT_EXCLUDE": item.get("exclude", ""), "AT_HOSTS_PIN": item.get("hosts_pin", "")}
    e = " ".join(f"-E {shlex.quote(f'{k}={v}')}" for k, v in envs.items() if v)
    # systemd-run: a atualização continua mesmo se o ssh cair; sem systemd, nohup
    inicio = (f"if command -v systemd-run >/dev/null; then systemd-run --unit={unit} --collect --no-block {e} "
              f"-p StandardOutput=append:{logf} -p StandardError=append:{logf} sh /root/.atualizem-upgrade.sh; "
              f"else env {' '.join(shlex.quote(f'{k}={v}') for k, v in envs.items() if v)} "
              f"nohup sh /root/.atualizem-upgrade.sh >>{logf} 2>&1 </dev/null & fi")
    rc, _, err = ssh.rodar(h, ssh.como_root({}, f"sh -c {shlex.quote(inicio)}"), porta=porta)
    if rc != 0:
        raise AplicarErro(f"não consegui iniciar a atualização: {ssh.ultima_linha(err, rc)}")
    log(f"   {h.nome}: rodando no alvo (log {logf})")
    t0, falhas = time.time(), 0
    while time.time() - t0 < max_min * 60:
        time.sleep(20)
        rc, out, _ = ssh.rodar(h, ssh.como_root({}, f"grep -h '^AT-' {logf} | tail -n 6"), timeout=60, porta=porta)
        if rc != 0:     # ssh caiu (ex.: rede reiniciou durante o upgrade) — tenta de novo
            falhas += 1
            if falhas > 30:
                raise AplicarErro(f"perdi a conexão durante a atualização; confira {logf} no alvo")
            continue
        falhas = 0
        if m := re.search(r"AT-DONE rc=(\d+)", out):
            _, cauda, _ = ssh.rodar(h, ssh.como_root({}, f"tail -n 20 {logf}"), timeout=60, porta=porta)
            return int(m.group(1)), logf, cauda
    raise AplicarErro(f"passou de {max_min} min; segue rodando no alvo, log em {logf}")


def verificar(h, porta, pre, tentativas=8, espera=20):
    """Serviços reiniciam durante o upgrade: reavalia por até tentativas×espera segundos."""
    probs, pos = ["sem resposta"], None
    for _ in range(tentativas):
        try:
            pos = _check(h, porta, "post")
            probs = comparar(pre, pos)
            if not probs:
                return pos, []
        except AplicarErro as e:
            probs = [str(e)]
        time.sleep(espera)
    return pos, probs


def aplicar_item(h, item, porta, simular=False, log=print, experts=None):
    """→ dict status: simulado | bloqueado | ok | falhou-verificacao | erro."""
    res = {"host": h.nome, "onda": item["onda"], "status": "erro", "detalhe": ""}
    try:
        pre = _check(h, porta, "pre", item["upgrade"], item["pacotes"])
        res["avisos"] = pre["aviso"]
        if pre["bloqueio"]:
            res.update(status="bloqueado", detalhe="; ".join(pre["bloqueio"]))
            return res
        res["detalhe"] = f"{pre['k'].get('pending', '?')} pacote(s) a atualizar"
        if simular:
            res["status"] = "simulado"
            sims = [e for n, e in (experts or {}).items()
                    if n in item.get("especialidades", []) and e.simular and item.get("stacks")]
            for e in sims:
                log(f"   {h.nome}: simulando {e.nome} (pode levar minutos) …")
                rc, out, err = ssh.rodar(h, ssh.como_root({}, f"sh -c {shlex.quote(e.render(e.simular))}"),
                                         porta=porta, timeout=e.timeout_min * 60)
                linhas = [x for x in (out + err).splitlines() if x.strip()][-6:]
                res.setdefault("especialidades", {})[e.nome] = {"rc": rc, "saida": linhas}
                res["detalhe"] += f"; {e.nome}: {linhas[-1][:120] if linhas else 'rc=' + str(rc)}"
            return res
        mx = max([90] + [e.timeout_min + 30 for n, e in (experts or {}).items() if n in item.get("especialidades", [])])
        rc, logf, cauda = _rodar_upgrade(h, porta, item, log, experts, mx)
        res["log"] = logf
        if rc != 0:
            ultima = [x for x in cauda.splitlines() if x.startswith(("E:", "Error", "ERRO"))][-1:] or [""]
            res.update(status="erro", detalhe=f"atualização terminou com rc={rc} {ultima[0][:150]} (log {logf})")
            return res
        pos, probs = verificar(h, porta, pre)
        if probs:
            res.update(status="falhou-verificacao", detalhe="; ".join(probs))
            return res
        k = pos["k"]
        svc = k.get("svc_restart", "")
        res.update(status="ok", detalhe=(f"restam {k.get('remaining', '?')} pendentes; "
                                         f"reboot={'sim' if k.get('reboot_required') == '1' else 'não'}"
                                         + (f"; serviços com biblioteca antiga: {svc}" if svc else "")),
                   reboot=k.get("reboot_required") == "1", servicos_antigos=svc)
        return res
    except AplicarErro as e:
        res.update(status="erro", detalhe=str(e))
        return res


def aplicar_lote(con, hosts_por_nome, itens, paralelo=4, simular=False, log=print, experts=None):
    """Canário primeiro; depois o resto em paralelo; hipervisores um por vez no fim."""
    portas = {r["nome"]: r["porta_ok"] for r in con.execute("SELECT nome, porta_ok FROM hosts")}
    comuns = [i for i in itens if not i["hipervisor"]]
    hips = [i for i in itens if i["hipervisor"]]
    resultados = []

    def um(i):
        h = hosts_por_nome[i["host"]]
        log(f"== {h.nome}: onda {i['onda']} ({i['acao']}){' [simulação]' if simular else ''}")
        r = aplicar_item(h, i, portas.get(h.nome), simular, log, experts)
        r["item"] = i
        log(f"   {h.nome} → {r['status'].upper()}: {r['detalhe']}")
        return r

    def guardar(r):  # SQLite só na thread principal
        if not simular:
            i = r["item"]
            db.registrar(con, i["host"], str(i["onda"]), r["status"], r["detalhe"], r.get("log"), i["pacotes"])
        resultados.append(r)
        return r

    ruins = ("erro", "falhou-verificacao")
    if comuns:
        primeiro = guardar(um(comuns[0]))
        if primeiro["status"] in ruins and not simular:
            log("   canário falhou: o lote parou aqui. Nada mais foi tocado.")
            return resultados
        with ThreadPoolExecutor(max_workers=max(1, paralelo)) as ex:
            futs = [ex.submit(um, i) for i in comuns[1:]]
            for f in as_completed(futs):
                guardar(f.result())
    for i in hips:
        r = guardar(um(i))
        if r["status"] in ruins and not simular:
            log("   hipervisor falhou na verificação: os próximos não foram tocados.")
            break
    return resultados
