"""Estado local (SQLite): fatos por host, pacotes pendentes, stacks, vulnerabilidades e execuções."""
import json
import sqlite3
import time

from .config import dir_estado

SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts (
  nome TEXT PRIMARY KEY, grupo TEXT, origem TEXT, destino TEXT, porta_ok INTEGER,
  tentado_em INTEGER, coletado_em INTEGER, erro TEXT, fatos TEXT,
  n_updates INTEGER DEFAULT 0, n_seg INTEGER DEFAULT 0, reboot INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS pacotes (
  host TEXT, nome TEXT, fonte TEXT, atual TEXT, novo TEXT, seg INTEGER, origem TEXT,
  PRIMARY KEY (host, nome)
);
CREATE TABLE IF NOT EXISTS advisories (host TEXT, id TEXT, severidade TEXT, pacote TEXT);
CREATE TABLE IF NOT EXISTS stacks (host TEXT, nome TEXT, versao TEXT, PRIMARY KEY (host, nome, versao));
CREATE TABLE IF NOT EXISTS vulns (
  host TEXT, id TEXT, cve TEXT, fonte TEXT, pacotes TEXT, prioridade TEXT, score REAL,
  cvss REAL, sev_distro TEXT, kev INTEGER, epss REAL, corrigida INTEGER, resumo TEXT,
  PRIMARY KEY (host, id, fonte)
);
CREATE TABLE IF NOT EXISTS cache (chave TEXT PRIMARY KEY, em INTEGER, valor TEXT);
CREATE TABLE IF NOT EXISTS execucoes (
  host TEXT, em INTEGER, onda TEXT, status TEXT, detalhe TEXT, log TEXT, pacotes TEXT
);
"""


def conectar(caminho=None):
    con = sqlite3.connect(caminho or dir_estado() / "state.db", timeout=30)
    con.executescript(SCHEMA)
    con.row_factory = sqlite3.Row
    return con


def sincronizar(con, hosts):
    nomes = [h.nome for h in hosts]
    for h in hosts:
        con.execute("""INSERT INTO hosts (nome, grupo, origem, destino) VALUES (?,?,?,?)
                       ON CONFLICT(nome) DO UPDATE SET grupo=excluded.grupo, origem=excluded.origem,
                       destino=excluded.destino""", (h.nome, h.grupo, h.origem, h.destino))
    if nomes:
        q = ",".join("?" * len(nomes))
        for t, c in (("hosts", "nome"), ("pacotes", "host"), ("stacks", "host"),
                     ("advisories", "host"), ("vulns", "host")):
            con.execute(f"DELETE FROM {t} WHERE {c} NOT IN ({q})", nomes)
    con.commit()


def salvar_coleta(con, nome, fatos, pacotes, stacks, advs, porta):
    agora = int(time.time())
    con.execute("""UPDATE hosts SET tentado_em=?, coletado_em=?, erro=NULL, fatos=?, porta_ok=?,
                   n_updates=?, n_seg=?, reboot=? WHERE nome=?""",
                (agora, agora, json.dumps(fatos), porta, len(pacotes),
                 sum(1 for p in pacotes if p["seg"]), int(fatos.get("reboot_required") == "1"), nome))
    for t in ("pacotes", "stacks", "advisories"):
        con.execute(f"DELETE FROM {t} WHERE host=?", (nome,))
    con.executemany("INSERT OR REPLACE INTO pacotes VALUES (?,?,?,?,?,?,?)",
                    [(nome, p["nome"], p["fonte"], p["atual"], p["novo"], int(p["seg"]), p["origem"])
                     for p in pacotes])
    con.executemany("INSERT OR IGNORE INTO stacks VALUES (?,?,?)",
                    [(nome, s["nome"], s["versao"]) for s in stacks])
    con.executemany("INSERT INTO advisories VALUES (?,?,?,?)",
                    [(nome, a["id"], a["severidade"], a["pacote"]) for a in advs])
    con.commit()


def salvar_erro(con, nome, erro):
    con.execute("UPDATE hosts SET tentado_em=?, erro=? WHERE nome=?", (int(time.time()), erro, nome))
    con.commit()


def fatos(row):
    try:
        return json.loads(row["fatos"] or "{}")
    except (TypeError, ValueError):
        return {}


def cache_get(con, chave, max_idade_s):
    r = con.execute("SELECT em, valor FROM cache WHERE chave=?", (chave,)).fetchone()
    if r and time.time() - r["em"] < max_idade_s:
        return json.loads(r["valor"])
    return None


def cache_set(con, chave, valor):
    con.execute("INSERT OR REPLACE INTO cache VALUES (?,?,?)", (chave, int(time.time()), json.dumps(valor)))


def registrar(con, host, onda, status, detalhe, log=None, pacotes=None):
    con.execute("INSERT INTO execucoes VALUES (?,?,?,?,?,?,?)",
                (host, int(time.time()), onda, status, detalhe, log, " ".join(pacotes or [])))
    con.commit()
