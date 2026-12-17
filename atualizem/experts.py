"""Especialidades: o que o atualizem-tudo sabe sobre cada stack, em arquivos simples.

Cada especialidade é uma pasta com:
  expert.toml  — como detectar, ver versão, checar/aplicar atualização e verificar (comandos sh)
  NOTES.md     — conhecimento para a skill (pegadinhas, riscos, aprendizados), lido quando a stack aparece

Onde ficam (a segunda sobrescreve a primeira pelo `nome`):
  <skill>/experts/<nome>/                       — as que vêm com a skill
  ~/.config/atualizem-tudo/experts/<nome>/      — as suas (ou ajustes nas da skill)

Opções de cada especialidade ([opcoes] no expert.toml) podem ser trocadas na config do usuário:
  [especialidades.plesk]
  release = "current"
  ativa = false            # desliga a especialidade
Nos comandos, {{opcao}} vira o valor da opção.
"""
import re
import shlex
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .config import ConfigError, dir_config

RAIZ = Path(__file__).resolve().parent.parent
TIPOS = ("painel", "hipervisor", "app", "plataforma")
QUANDO = ("depois-do-so", "antes-do-so")
CHAVES = {"nome", "descricao", "tipo", "detectar", "versao", "checar", "simular", "atualizar", "verificar",
          "quando", "confirmar", "um_por_vez", "upgrade_so", "palavras_cve", "timeout_min", "opcoes",
          "documentacao"}


@dataclass
class Expert:
    nome: str
    descricao: str
    tipo: str
    detectar: str
    pasta: Path
    versao: str = ""
    checar: str = ""          # só leitura; imprime algo = há atualização (vira linha X na coleta)
    simular: str = ""         # só leitura, pode ser lento: roda em `aplicar --simular` (ex.: --dry-run)
    atualizar: str = ""       # vazio = só conhecimento (NOTES.md), sem ação
    verificar: str = ""       # depois de atualizar; saída != 0 = falhou
    quando: str = "depois-do-so"
    confirmar: bool = False   # exige confirmação mesmo no modo tudo
    um_por_vez: bool = False  # nunca em paralelo (hipervisor)
    upgrade_so: str = ""      # força o modo do SO neste host: "completo" (ex.: Proxmox exige dist-upgrade)
    palavras_cve: list = field(default_factory=list)
    timeout_min: int = 60
    opcoes: dict = field(default_factory=dict)
    documentacao: str = ""

    @property
    def hipervisor(self):
        return self.tipo == "hipervisor"

    @property
    def notas(self):
        p = self.pasta / "NOTES.md"
        return p.read_text() if p.exists() else ""

    def render(self, cmd):
        def troca(m):
            k = m.group(1)
            if k not in self.opcoes:
                raise ConfigError(f"especialidade {self.nome}: {{{{{k}}}}} sem valor em [opcoes]")
            v = str(self.opcoes[k])
            if not re.match(r"^[A-Za-z0-9_.,:/=+-]*$", v):
                raise ConfigError(f"especialidade {self.nome}: opção {k}={v!r} tem caracteres não permitidos")
            return v
        return re.sub(r"\{\{(\w+)\}\}", troca, cmd)


def _ler(pasta):
    p = pasta / "expert.toml"
    try:
        d = tomllib.loads(p.read_text())
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise ConfigError(f"{p}: {e}") from e
    extra = set(d) - CHAVES
    if extra:
        raise ConfigError(f"{p}: chaves desconhecidas {sorted(extra)}")
    for k in ("nome", "descricao", "tipo", "detectar"):
        if not d.get(k):
            raise ConfigError(f"{p}: falta '{k}'")
    if d["tipo"] not in TIPOS:
        raise ConfigError(f"{p}: tipo deve ser um de {TIPOS}")
    if d.get("quando", "depois-do-so") not in QUANDO:
        raise ConfigError(f"{p}: quando deve ser um de {QUANDO}")
    if not re.match(r"^[a-z0-9][a-z0-9-]*$", d["nome"]):
        raise ConfigError(f"{p}: nome só com minúsculas, números e hífen")
    return Expert(pasta=pasta, **d)


def carregar(cfg_especialidades=None):
    """→ {nome: Expert} já com as opções do usuário aplicadas; desativadas ficam de fora."""
    cfg_especialidades = cfg_especialidades or {}
    achados = {}
    for base in (RAIZ / "experts", dir_config() / "experts"):
        if base.is_dir():
            for pasta in sorted(base.iterdir()):
                if (pasta / "expert.toml").exists():
                    e = _ler(pasta)
                    achados[e.nome] = e
    out = {}
    for nome, e in achados.items():
        u = cfg_especialidades.get(nome, {})
        if u.get("ativa", True) is False:
            continue
        extra = set(u) - set(e.opcoes) - {"ativa"}
        if extra:
            raise ConfigError(f"[especialidades.{nome}]: opções desconhecidas {sorted(extra)}; "
                              f"disponíveis: {sorted(e.opcoes)}")
        e.opcoes = {**e.opcoes, **u}
        e.opcoes.pop("ativa", None)
        out[nome] = e
    return out


# ---------- shell gerado para rodar no alvo ----------
def bloco_coleta(experts):
    """Detecção + versão + checagem (só leitura) de todas as especialidades."""
    linhas = ["# ---------- especialidades ----------"]
    for e in experts.values():
        n = shlex.quote(e.nome)
        corpo = [f"  v=$( ( {e.render(e.versao)} ) 2>/dev/null | head -n1 | tr -d '\\r' | cut -c1-120 )" if e.versao
                 else "  v=present",
                 f"  printf 'S\\t%s\\t%s\\n' {n} \"${{v:-present}}\""]
        if e.checar:
            corpo.append(f"  ( {e.render(e.checar)} ) 2>/dev/null | head -n3 | "
                         f"while IFS= read -r l; do printf 'X\\t%s\\t%s\\n' {n} \"$l\"; done")
        linhas.append(f"if ( {e.detectar} ) >/dev/null 2>&1; then\n" + "\n".join(corpo) + "\nfi")
    return "\n".join(linhas) + "\n"


def bloco_atualizar(experts, quando):
    """Atualização das especialidades presentes no host, na fase `quando`."""
    linhas = []
    for e in experts.values():
        if not e.atualizar or e.quando != quando:
            continue
        n = e.nome
        cond = '[ "$rc" -eq 0 ] && [ -z "$PKGS" ] && [ "${AT_STACKS:-0}" = 1 ]'
        verif = (f"\n    if [ \"$rc\" -eq 0 ]; then ( {e.render(e.verificar)} ) </dev/null || "
                 f"{{ rc=$?; echo \"AT-STACK {n} verificacao falhou\"; }}; fi") if e.verificar else ""
        linhas.append(
            f"if {cond} && ( {e.detectar} ) >/dev/null 2>&1; then\n"
            f"    echo \"AT-STACK {n} inicio\"\n"
            f"    ( {e.render(e.atualizar)} ) </dev/null || rc=$?{verif}\n"
            f"    echo \"AT-STACK {n} rc=$rc\"\nfi")
    return "\n".join(linhas) + "\n"
