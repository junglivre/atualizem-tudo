"""Config do atualizem-tudo (TOML) e resolução dos hosts.

Duas formas de declarar servidores, que podem ser usadas juntas:
  1. [ssh_config]: cada `Host` do ~/.ssh/config vira um servidor (acesso, porta, jump e
     usuário ficam no próprio ssh_config, que a pessoa já usa todo dia);
  2. [[host]]: declaração explícita (endereço, porta, usuário, jump).
[[grupo]] aplica política (modo, reboot, protegido...) a vários hosts por padrão glob.
"""
import fnmatch
import glob
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

MODOS = ("relatorio", "criticas", "tudo")
UPGRADES = ("seguro", "completo")
REBOOTS = ("nunca", "perguntar", "auto")
SERVICOS = ("listar", "reiniciar")

POLITICA_PADRAO = {
    "modo": "relatorio",        # relatorio | criticas | tudo
    "upgrade": "seguro",        # seguro (nunca remove pacote) | completo (dist-upgrade)
    "reboot": "nunca",          # nunca | perguntar | auto
    "servicos": "listar",       # listar | reiniciar (serviços presos em biblioteca antiga)
    "stacks": True,             # roda as especialidades (Plesk, cPanel…) na onda geral
    "hipervisor": "confirmar",  # confirmar | auto — Proxmox sempre um nó por vez
    "protegido": False,         # true = nunca entra em execução automática
    "paralelo": 4,
}
CHAVES_POLITICA = set(POLITICA_PADRAO) - {"paralelo"}
CHAVES_HOST = {"nome", "endereco", "porta", "portas", "usuario", "jump", "grupo", "local",
               "desativado", "notas", "timeout", "refresh"} | CHAVES_POLITICA
CHAVES_GRUPO = {"nome", "hosts"} | CHAVES_POLITICA


class ConfigError(Exception):
    pass


def dir_config():
    return Path(os.environ.get("AT_CONFIG_DIR") or
                Path(os.environ.get("XDG_CONFIG_HOME", "~/.config")).expanduser() / "atualizem-tudo")


def arquivo_config():
    return Path(os.environ.get("AT_CONFIG") or dir_config() / "config.toml")


def dir_estado():
    d = Path(os.environ.get("AT_STATE_DIR") or
             Path(os.environ.get("XDG_STATE_HOME", "~/.local/state")).expanduser() / "atualizem-tudo")
    d.mkdir(parents=True, exist_ok=True)
    return d


@dataclass
class Host:
    nome: str
    destino: str                 # alias do ssh_config, nome DNS ou IP
    origem: str = "config"       # config | ssh_config
    porta: int | None = None
    portas: list = field(default_factory=list)
    usuario: str | None = None
    jump: str | None = None
    local: bool = False          # roda na própria máquina de controle, sem ssh
    grupo: str = ""
    desativado: str = ""
    notas: str = ""
    timeout: int = 240
    chave: str = ""            # chave SSH dedicada (vazio = a do agente / ~/.ssh/config)
    so_chave: bool = False     # true = só a chave dedicada (IdentitiesOnly)
    refresh: bool = True
    politica: dict = field(default_factory=dict)

    def __getattr__(self, k):    # h.modo, h.reboot... vêm da política efetiva
        pol = self.__dict__.get("politica", {})
        if k in pol:
            return pol[k]
        raise AttributeError(k)


@dataclass
class Config:
    caminho: Path
    controle: dict
    politica: dict
    cve: dict
    avisos: dict
    hosts: list
    especialidades: dict = field(default_factory=dict)   # opções por especialidade
    experts: dict = field(default_factory=dict)          # {nome: Expert}, carregado na CLI

    @property
    def remoto(self):
        return self.controle.get("onde") == "remoto"


def _validar(nome, d, chaves, onde):
    extra = set(d) - chaves
    if extra:
        raise ConfigError(f"{onde} '{nome}': chaves desconhecidas {sorted(extra)} (veja references/configuration.md)")
    for k, ok in (("modo", MODOS), ("upgrade", UPGRADES), ("reboot", REBOOTS), ("servicos", SERVICOS)):
        if k in d and d[k] not in ok:
            raise ConfigError(f"{onde} '{nome}': {k} = {d[k]!r}; use um de {ok}")


def aliases_ssh_config(arquivo="~/.ssh/config"):
    """Nomes concretos de `Host` no ssh_config (segue Include; ignora padrões com * ? !)."""
    base = Path("~/.ssh").expanduser()
    vistos, nomes = set(), []

    def ler(caminho):
        caminho = Path(caminho).expanduser()
        if not caminho.is_absolute():
            caminho = base / caminho
        for p in sorted(glob.glob(str(caminho))):
            if p in vistos:
                continue
            vistos.add(p)
            try:
                linhas = Path(p).read_text(errors="replace").splitlines()
            except OSError:
                continue
            for linha in linhas:
                partes = linha.strip().split()
                if not partes or partes[0].startswith("#"):
                    continue
                chave = partes[0].lower()
                if chave == "include":
                    for inc in partes[1:]:
                        ler(inc)
                elif chave == "host":
                    for n in partes[1:]:
                        if not any(c in n for c in "*?!") and n not in nomes:
                            nomes.append(n)

    ler(arquivo)
    return nomes


def _casa(nome, padroes):
    return any(fnmatch.fnmatchcase(nome, p) for p in padroes)


def carregar(caminho=None):
    caminho = Path(caminho or arquivo_config())
    if not caminho.exists():
        raise ConfigError(f"config não encontrada em {caminho}. Rode: atualizem configurar")
    with open(caminho, "rb") as f:
        try:
            d = tomllib.load(f)
        except tomllib.TOMLDecodeError as e:
            raise ConfigError(f"{caminho}: TOML inválido: {e}") from e

    extra = set(d) - {"controle", "ssh", "politica", "cve", "ssh_config", "host", "grupo", "especialidades", "avisos"}
    if extra:
        raise ConfigError(f"{caminho}: seções desconhecidas {sorted(extra)} (veja references/configuration.md)")
    if "plesk_release" in d.get("politica", {}):
        raise ConfigError("[politica] plesk_release mudou para [especialidades.plesk] release = 'latest'|'current'")
    controle = {"onde": "local", "dir": "/opt/atualizem-tudo", **d.get("controle", {})}
    if controle["onde"] not in ("local", "remoto"):
        raise ConfigError("[controle] onde = 'local' ou 'remoto'")
    no_controle = os.environ.get("AT_NO_CONTROLE") == "1" or controle["onde"] == "local"
    if controle["onde"] == "remoto" and not controle.get("remoto"):
        raise ConfigError("[controle] onde = 'remoto' exige remoto = '<alias ssh do servidor de controle>'")

    sshc = d.get("ssh", {})
    _validar("ssh", sshc, {"chave", "so_chave"}, "[ssh]")
    politica = {**POLITICA_PADRAO, **d.get("politica", {})}
    _validar("politica", politica, set(POLITICA_PADRAO), "[politica]")
    cve = {"dias_noticias": 14, "epss_alto": 0.10, "cache_horas": 12, **d.get("cve", {})}
    avisos = d.get("avisos", {})

    grupos = d.get("grupo", [])
    for g in grupos:
        if "nome" not in g or "hosts" not in g:
            raise ConfigError("todo [[grupo]] precisa de nome e hosts")
        _validar(g["nome"], g, CHAVES_GRUPO, "grupo")

    hosts, vistos = [], set()
    sc = {"usar": False, "incluir": ["*"], "excluir": [], "arquivo": "~/.ssh/config", **d.get("ssh_config", {})}
    if sc["usar"]:
        for alias in aliases_ssh_config(sc["arquivo"]):
            if _casa(alias, sc["incluir"]) and not _casa(alias, sc["excluir"]):
                hosts.append({"nome": alias, "_origem": "ssh_config"})
                vistos.add(alias)
    for raw in d.get("host", []):
        if "nome" not in raw:
            raise ConfigError("todo [[host]] precisa de nome")
        _validar(raw["nome"], raw, CHAVES_HOST, "host")
        if raw["nome"] in vistos:  # [[host]] com o mesmo nome de um alias só ajusta política
            alvo = next(h for h in hosts if h["nome"] == raw["nome"])
            alvo.update(raw)
            continue
        vistos.add(raw["nome"])
        hosts.append(dict(raw))

    out = []
    for raw in hosts:
        grupo = raw.get("grupo") or next((g["nome"] for g in grupos if _casa(raw["nome"], g["hosts"])), "")
        g = next((x for x in grupos if x["nome"] == grupo), {})
        pol = {**politica, **{k: v for k, v in g.items() if k in CHAVES_POLITICA},
               **{k: v for k, v in raw.items() if k in CHAVES_POLITICA}}
        origem = raw.get("_origem", "config")
        portas = raw.get("portas") or ([raw["porta"]] if raw.get("porta") else [])
        out.append(Host(
            nome=raw["nome"], destino=raw.get("endereco") or raw["nome"], origem=origem,
            porta=portas[0] if portas else None, portas=portas, usuario=raw.get("usuario"),
            jump=raw.get("jump"), grupo=grupo,
            # no servidor de controle, o host que é ele mesmo roda local (sem ssh em si mesmo)
            local=bool(raw.get("local")) or (raw["nome"] == controle.get("proprio") and no_controle),
            desativado=raw.get("desativado", ""), notas=raw.get("notas", ""),
            timeout=raw.get("timeout", 240), refresh=raw.get("refresh", True), politica=pol,
            chave=sshc.get("chave", ""), so_chave=bool(sshc.get("so_chave", False))))
    return Config(caminho, controle, politica, cve, avisos, out, d.get("especialidades", {}))


def selecionar(cfg, nomes=None, grupos=None):
    """Filtra hosts por nome/glob e grupo. Sem filtro = todos os não desativados."""
    hs = [h for h in cfg.hosts if not h.desativado]
    if nomes:
        hs = [h for h in hs if _casa(h.nome, nomes)]
        faltando = [n for n in nomes if not any(ch in n for ch in "*?[") and n not in {h.nome for h in hs}]
        if faltando:
            raise ConfigError(f"hosts fora da config: {faltando}")
    if grupos:
        hs = [h for h in hs if h.grupo in grupos]
    return hs


def modo_efetivo(host, pedido=None):
    """O modo pedido na mensagem vence o da config; `protegido` nunca roda sozinho."""
    m = pedido or host.modo
    if host.protegido and m != "relatorio":
        return "relatorio"
    return m
