"""E3 - Latencia: mesma operacao, mesma maquina, protocolos/transportes diferentes.

Mede chamadas "quentes" (sessao ja aberta) e "frias" (abrir conexao/sessao + 1 chamada).
Todos os servidores rodam localmente; o numero mede o custo do protocolo + SDK,
nao rede. Parametros por variavel de ambiente: LAB_N (padrao 300), LAB_N_FRIO (30).
"""

from __future__ import annotations

import asyncio
import csv
import json
import os
import time

from mcp import Client, StdioServerParameters

from clientes import cliente_a2a
from core import credenciais
from experimentos.infra import PY, a2a, caminho, mcp_http, resumo_ms, salvar_json

N = int(os.environ.get("LAB_N", 300))
N_FRIO = int(os.environ.get("LAB_N_FRIO", 30))
AQUEC = 20
CRED = credenciais.emitir_credencial("did:example:bench", "curso", "ADS")
OPERACOES = {
    "hash_sha256": {"texto": "laboratorio mcp vs a2a"},
    "verificar_credencial": {"credencial": CRED},
}
URL_MCP, URL_A2A = "http://127.0.0.1:18001/mcp", "http://127.0.0.1:18002"


def _stdio():
    return StdioServerParameters(command=PY, args=["mcp_server/server.py"])


async def _quente_mcp(alvo, modo: str, op: str) -> list[float]:
    async with Client(alvo, cache=None, mode=modo) as c:
        for _ in range(AQUEC):
            await c.call_tool(op, OPERACOES[op])
        t = []
        for _ in range(N):
            t0 = time.perf_counter()
            r = await c.call_tool(op, OPERACOES[op])
            t.append((time.perf_counter() - t0) * 1000)
            assert not r.is_error
        return t


async def _quente_a2a(op: str) -> list[float]:
    cli = await cliente_a2a.abrir(URL_A2A)
    for _ in range(AQUEC):
        await cliente_a2a.chamar(cli, op, OPERACOES[op])
    t = []
    for _ in range(N):
        t0 = time.perf_counter()
        r, _ = await cliente_a2a.chamar(cli, op, OPERACOES[op])
        t.append((time.perf_counter() - t0) * 1000)
        assert r is not None
    await cli.close()
    return t


async def _frio_mcp(alvo, modo: str) -> list[float]:
    t = []
    for _ in range(N_FRIO):
        t0 = time.perf_counter()
        async with Client(alvo, cache=None, mode=modo) as c:
            await c.call_tool("hash_sha256", OPERACOES["hash_sha256"])
        t.append((time.perf_counter() - t0) * 1000)
    return t


async def _frio_a2a(verificar_assinatura: bool) -> list[float]:
    t = []
    for _ in range(N_FRIO):
        t0 = time.perf_counter()
        cli = await cliente_a2a.abrir(URL_A2A, verificar_assinatura=verificar_assinatura)
        await cliente_a2a.chamar(cli, "hash_sha256", OPERACOES["hash_sha256"])
        await cli.close()
        t.append((time.perf_counter() - t0) * 1000)
    return t


async def _rodar() -> dict:
    quente, frio = {}, {}
    for op in OPERACOES:
        quente[("MCP stdio", op)] = await _quente_mcp(_stdio(), "auto", op)
        quente[("MCP HTTP 2026-07-28", op)] = await _quente_mcp(URL_MCP, "auto", op)
        quente[("MCP HTTP legado", op)] = await _quente_mcp(URL_MCP, "legacy", op)
        quente[("A2A JSON-RPC", op)] = await _quente_a2a(op)
    frio["MCP stdio (inclui iniciar processo)"] = await _frio_mcp(_stdio(), "auto")
    frio["MCP HTTP 2026-07-28"] = await _frio_mcp(URL_MCP, "auto")
    frio["MCP HTTP legado"] = await _frio_mcp(URL_MCP, "legacy")
    frio["A2A JSON-RPC (card + verificar assinatura)"] = await _frio_a2a(True)
    frio["A2A JSON-RPC (card sem verificar assinatura)"] = await _frio_a2a(False)
    return {"quente": quente, "frio": frio}


def executar() -> dict:
    with mcp_http(18001), a2a(18002):
        bruto = asyncio.run(_rodar())

    with caminho("e3_latencia_amostras.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["cenario", "transporte", "operacao", "amostra", "ms"])
        for (tr, op), xs in bruto["quente"].items():
            w.writerows(["quente", tr, op, i, round(x, 4)] for i, x in enumerate(xs))
        for tr, xs in bruto["frio"].items():
            w.writerows(["frio", tr, "conectar+hash_sha256", i, round(x, 4)] for i, x in enumerate(xs))

    resumo = {
        "parametros": {"N_quente": N, "N_frio": N_FRIO, "aquecimento": AQUEC},
        "quente": {f"{tr} | {op}": resumo_ms(xs) for (tr, op), xs in bruto["quente"].items()},
        "frio": {tr: resumo_ms(xs) for tr, xs in bruto["frio"].items()},
    }
    salvar_json("e3_latencia_resumo.json", resumo)
    return resumo


if __name__ == "__main__":
    print(json.dumps(executar(), indent=2, ensure_ascii=False))
