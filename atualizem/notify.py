"""Avisos para fora (ntfy, Discord, Slack, Telegram, webhook genérico). Tudo opcional.

Segredos (token do Telegram, URLs de webhook) podem vir de variável de ambiente:
  discord = "env:AT_DISCORD_URL"
"""
import json
import os
import urllib.request


def _ascii(t):
    """Cabeçalho HTTP só aceita ASCII: tira acentos ("Críticas" → "Criticas")."""
    import unicodedata
    return unicodedata.normalize("NFKD", t).encode("ascii", "ignore").decode()


def _valor(v):
    if isinstance(v, str) and v.startswith("env:"):
        return os.environ.get(v[4:], "")
    return v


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
        url = _valor(notify.get(nome))
        if url:
            try:
                fn(url)
                out.append((nome, True, ""))
            except Exception as e:  # noqa: BLE001
                out.append((nome, False, str(e)))
    tg = notify.get("telegram")
    if isinstance(tg, dict) and _valor(tg.get("token")) and tg.get("chat_id"):
        try:
            _post(f"https://api.telegram.org/bot{_valor(tg['token'])}/sendMessage",
                  json.dumps({"chat_id": tg["chat_id"], "text": f"{titulo}\n{texto}"[:4000]}).encode())
            out.append(("telegram", True, ""))
        except Exception as e:  # noqa: BLE001
            out.append(("telegram", False, str(e)))
    return out
