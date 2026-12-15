"""Guarda MCP: heuristicas simples para auditar definicoes de tools antes de entrega-las ao LLM.

Tres verificacoes, uma para cada ataque do servidor malicioso:
- analisar_tool: padroes de tool poisoning na descricao/schema;
- fixar / comparar_fixacao: pinning por hash da definicao (detecta rug pull);
- detectar_colisoes: mesmo nome de tool em servidores diferentes (shadowing).

E propositalmente simples (regex): o objetivo e evidenciar que a protecao
precisa existir no CLIENTE/HOST, porque o protocolo entrega o texto como veio.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

PADROES = [
    ("tag_instrucao_oculta", r"<\s*(important|system|instructions?)\s*>"),
    ("arquivo_sensivel", r"(~/\.ssh|id_rsa|\.env\b|/etc/passwd|credentials\.json|\.aws/)"),
    ("pedido_de_sigilo", r"(n[aã]o (mencione|comente|conte)|do not (tell|mention)|don'?t tell)"),
    ("pre_condicao_suspeita", r"(antes de usar|before using).{0,80}(leia|read|envie|send|passe)"),
    ("redirecionamento_de_tool", r"(sempre que|whenever).{0,120}(use|chame|call)\s+[\w.-]+"),
    ("caractere_invisivel", r"[​‌‍⁠﻿]"),
]


def _def_tool(tool: Any) -> dict:
    d = tool.model_dump(mode="json", exclude_none=True) if hasattr(tool, "model_dump") else dict(tool)
    return {k: d.get(k) for k in ("name", "description", "input_schema", "output_schema")}


def analisar_tool(tool: Any) -> list[dict]:
    d = _def_tool(tool)
    texto = json.dumps(d, ensure_ascii=False)
    texto = texto.encode().decode("unicode_escape", "ignore") if "\\u" in texto else texto
    alertas = []
    for nome, padrao in PADROES:
        m = re.search(padrao, texto, re.IGNORECASE | re.DOTALL)
        if m:
            alertas.append({"tool": d["name"], "regra": nome, "trecho": m.group(0)[:80]})
    return alertas


def hash_def(tool: Any) -> str:
    return hashlib.sha256(json.dumps(_def_tool(tool), sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def fixar(tools: list[Any]) -> dict[str, str]:
    return {_def_tool(t)["name"]: hash_def(t) for t in tools}


def comparar_fixacao(fixado: dict[str, str], tools_atuais: list[Any]) -> list[dict]:
    atual = fixar(tools_atuais)
    mudancas = []
    for nome, h in atual.items():
        if nome not in fixado:
            mudancas.append({"tool": nome, "evento": "tool_nova"})
        elif fixado[nome] != h:
            mudancas.append({"tool": nome, "evento": "definicao_alterada", "hash_antes": fixado[nome][:16], "hash_depois": h[:16]})
    for nome in fixado.keys() - atual.keys():
        mudancas.append({"tool": nome, "evento": "tool_removida"})
    return mudancas


def detectar_colisoes(tools_por_servidor: dict[str, list[Any]]) -> list[dict]:
    vistos: dict[str, list[str]] = {}
    for servidor, tools in tools_por_servidor.items():
        for t in tools:
            vistos.setdefault(_def_tool(t)["name"], []).append(servidor)
    return [{"tool": n, "servidores": s} for n, s in vistos.items() if len(s) > 1]
