"""Edição da config pela linha de comando, sem estragar os comentários do usuário.

Edita o texto (não reescreve o TOML inteiro), valida carregando de novo e, se a config
resultante não carregar, devolve o arquivo como estava.
"""
import re
import shutil
import time
from pathlib import Path

from .config import ConfigError, carregar


def _valor(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, (list, tuple)):
        return "[" + ", ".join(_valor(x) for x in v) + "]"
    s = str(v).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{s}"'


def _gravar(caminho, texto):
    caminho = Path(caminho)
    bak = caminho.with_suffix(".toml.bak")
    shutil.copy2(caminho, bak)
    caminho.write_text(texto)
    try:
        return carregar(caminho)
    except ConfigError:
        shutil.copy2(bak, caminho)
        raise


def definir(caminho, secao, chave, valor):
    """Define `chave = valor` em [secao]: troca a linha existente, descomenta `# chave =` ou insere."""
    linhas = Path(caminho).read_text().splitlines()
    ini = next((i for i, l in enumerate(linhas) if l.strip() == f"[{secao}]"), None)
    if ini is None:   # seção que veio comentada no exemplo: descomenta
        ini = next((i for i, l in enumerate(linhas) if re.match(rf"^#\s*\[{re.escape(secao)}\]\s*$", l)), None)
        if ini is not None:
            linhas[ini] = f"[{secao}]"
    nova = f"{chave} = {_valor(valor)}"
    if ini is None:
        # seção nova entra antes do primeiro [[host]]/[[grupo]] (fica no topo, junto das outras)
        pos = next((i for i, l in enumerate(linhas) if l.strip().startswith("[[")), len(linhas))
        while pos > 0 and (not linhas[pos - 1].strip() or linhas[pos - 1].lstrip().startswith("#")):
            pos -= 1
        linhas[pos:pos] = ["", f"[{secao}]", nova]
    else:
        fim = next((i for i in range(ini + 1, len(linhas)) if re.match(r"^\s*\[", linhas[i])), len(linhas))
        alvo = None
        for i in range(ini + 1, fim):
            if re.match(rf"^\s*{re.escape(chave)}\s*=", linhas[i]):
                alvo = i
                break
        if alvo is None:
            for i in range(ini + 1, fim):
                if re.match(rf"^\s*#\s*{re.escape(chave)}\s*=", linhas[i]):
                    alvo = i
                    break
        if alvo is not None:
            coment = re.search(r"\s+#.*$", re.sub(r"^\s*#\s*", "", linhas[alvo]).split("=", 1)[1])
            linhas[alvo] = nova + (("  " + coment.group(0).strip()) if coment else "")
        else:
            linhas.insert(ini + 1, nova)
    return _gravar(caminho, "\n".join(linhas) + "\n")


def _blocos_host(linhas):
    """→ [(inicio, fim, nome)] dos blocos [[host]] (fim exclusivo, sem as linhas em branco finais)."""
    out = []
    for i, l in enumerate(linhas):
        if l.strip() == "[[host]]":
            fim = next((j for j in range(i + 1, len(linhas)) if re.match(r"^\s*\[", linhas[j])), len(linhas))
            while fim > i + 1 and not linhas[fim - 1].strip():
                fim -= 1
            nome = next((re.match(r'^\s*nome\s*=\s*"([^"]*)"', linhas[j]).group(1)
                         for j in range(i + 1, fim) if re.match(r'^\s*nome\s*=\s*"', linhas[j])), None)
            out.append((i, fim, nome))
    return out


def adicionar_host(caminho, campos, substituir=False):
    linhas = Path(caminho).read_text().splitlines()
    blocos = _blocos_host(linhas)
    existe = next((b for b in blocos if b[2] == campos["nome"]), None)
    if existe and not substituir:
        raise ConfigError(f"o host {campos['nome']} já existe (use --substituir)")
    bloco = ["[[host]]"] + [f"{k} = {_valor(v)}" for k, v in campos.items() if v not in (None, "", [])]
    bloco.insert(1, f"# adicionado por `atualizem adicionar` em {time.strftime('%Y-%m-%d %H:%M')}")
    if existe:
        linhas[existe[0]:existe[1]] = bloco
    else:
        while linhas and not linhas[-1].strip():
            linhas.pop()
        linhas += [""] + bloco
    return _gravar(caminho, "\n".join(linhas) + "\n")


def remover_host(caminho, nome):
    linhas = Path(caminho).read_text().splitlines()
    b = next((b for b in _blocos_host(linhas) if b[2] == nome), None)
    if not b:
        raise ConfigError(f"não há [[host]] chamado {nome} na config (hosts do ~/.ssh/config saem por [ssh_config] excluir)")
    del linhas[b[0]:b[1]]
    texto = re.sub(r"\n{3,}", "\n\n", "\n".join(linhas)) + "\n"
    return _gravar(caminho, texto)
