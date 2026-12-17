"""Avisos para fora (ntfy, Discord, Slack, Telegram, webhook genérico). Tudo opcional.

Segredos (token do Telegram, URLs de webhook) podem vir de variável de ambiente:
  discord = "env:AT_DISCORD_URL"
A variável é procurada no ambiente e, se não estiver lá, em ~/.config/atualizem-tudo/segredos.env
(linhas NOME=valor, chmod 600). O arquivo serve para o timer do systemd e para os comandos
repassados ao servidor de controle, que não herdam o ambiente de quem chamou.
"""
import json
import os
import urllib.request


def _ascii(t):
    """Cabeçalho HTTP só aceita ASCII: tira acentos ("Críticas" → "Criticas")."""
    import unicodedata
    return unicodedata.normalize("NFKD", t).encode("ascii", "ignore").decode()


def _segredos():
    from .config import dir_config
    f = dir_config() / "segredos.env"
    out = {}
    try:
        for linha in f.read_text().splitlines():
            linha = linha.strip()
            if linha and not linha.startswith("#") and "=" in linha:
                k, v = linha.split("=", 1)
                out[k.strip().removeprefix("export ").strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    return out


def _valor(v):
    if isinstance(v, str) and v.startswith("env:"):
        nome = v[4:]
        return os.environ.get(nome) or _segredos().get(nome, "")
    return v


def telegram_chats(token_ref="env:AT_TELEGRAM_TOKEN"):
    """Conversas que mandaram mensagem ao bot (getUpdates) → [(chat_id, tipo, nome)]."""
    token = _valor(token_ref)
    if not token:
        raise ValueError(f"token não encontrado ({token_ref}); grave em segredos.env")
    with urllib.request.urlopen(f"https://api.telegram.org/bot{token}/getUpdates", timeout=20) as r:
        dados = json.load(r)
    vistos = {}
    for u in dados.get("result", []):
        m = u.get("message") or u.get("channel_post") or u.get("my_chat_member") or {}
        c = m.get("chat") or {}
        if "id" in c:
            nome = c.get("title") or " ".join(x for x in (c.get("first_name"), c.get("last_name")) if x)
            vistos[c["id"]] = (c["id"], c.get("type", ""), nome or c.get("username", ""))
    return list(vistos.values())


def _post(url, corpo, tipo="application/json", extra=None):
    req = urllib.request.Request(url, data=corpo, headers={"Content-Type": tipo, **(extra or {})})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.status


def enviar(avisos, titulo, texto):
    """→ lista de (canal, ok, erro)."""
    out = []
    canais = {
        "ntfy": lambda u: _post(u, texto.encode(), "text/plain", {"Title": _ascii(titulo),
                                                                   "Priority": "high", "Tags": "rotating_light"}),
        "discord": lambda u: _post(u, json.dumps({"content": f"**{titulo}**\n{texto}"[:1990]}).encode()),
        "slack": lambda u: _post(u, json.dumps({"text": f"*{titulo}*\n{texto}"}).encode()),
        "webhook": lambda u: _post(u, json.dumps({"titulo": titulo, "texto": texto}).encode()),
    }
    for nome, fn in canais.items():
        url = _valor(avisos.get(nome))
        if url:
            try:
                fn(url)
                out.append((nome, True, ""))
            except Exception as e:  # noqa: BLE001
                out.append((nome, False, str(e)))
    tg = avisos.get("telegram")
    if isinstance(tg, dict) and _valor(tg.get("token")) and tg.get("chat_id"):
        try:
            _post(f"https://api.telegram.org/bot{_valor(tg['token'])}/sendMessage",
                  json.dumps({"chat_id": tg["chat_id"], "text": f"{titulo}\n{texto}"[:4000]}).encode())
            out.append(("telegram", True, ""))
        except Exception as e:  # noqa: BLE001
            out.append(("telegram", False, str(e)))
    return out
