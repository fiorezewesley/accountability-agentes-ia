"""E2 - Trafego no fio: a mesma tarefa em MCP (moderno e legado), MCP stdio e A2A.

Tarefa: descobrir capacidades, emitir uma credencial e verifica-la.
Um proxy gravador fica na frente de cada servidor e registra cada troca HTTP.
"""

from __future__ import annotations

import asyncio
import json
import sys

from mcp import Client, StdioServerParameters

from clientes import cliente_a2a
from experimentos.infra import PY, a2a, caminho, ler_jsonl, mcp_http, proxy, salvar_json

ARGS = {"sujeito": "did:example:aluno-42", "atributo": "curso", "valor": "ADS"}


def _metodo(reg: dict) -> str:
    corpo = reg.get("req_corpo")
    if isinstance(corpo, dict) and "method" in corpo:
        return corpo["method"]
    return f"{reg['metodo_http']} {reg['caminho']}"


def _resumir(regs: list[dict]) -> dict:
    regs = sorted(regs, key=lambda r: r["seq"])
    return {
        "round_trips_http": len(regs),
        "bytes_enviados": sum(r["req_bytes"] for r in regs),
        "bytes_recebidos": sum(r["resp_bytes"] for r in regs),
        "sequencia": [f"{_metodo(r)} -> {r['status']}" for r in regs],
    }


async def _mcp_http(url: str, modo: str) -> None:
    async with Client(url, cache=None, mode=modo) as c:
        await c.list_tools()
        vc = (await c.call_tool("emitir_credencial", ARGS)).structured_content
        await c.call_tool("verificar_credencial", {"credencial": vc})


async def _mcp_stdio(saida) -> None:
    params = StdioServerParameters(command=PY, args=["ferramentas/stdio_tee.py", str(saida), "--", PY, "mcp_server/server.py"])
    async with Client(params, cache=None) as c:
        await c.list_tools()
        vc = (await c.call_tool("emitir_credencial", ARGS)).structured_content
        await c.call_tool("verificar_credencial", {"credencial": vc})


async def _a2a(url: str, streaming: bool) -> list[dict]:
    cli = await cliente_a2a.abrir(url, streaming=streaming)
    vc, _ = await cliente_a2a.chamar(cli, "emitir_credencial", ARGS)
    eventos = []
    if streaming:
        # Tarefa longa: evidencia o ciclo de vida de Task do A2A (sem equivalente direto no MCP)
        _, eventos = await cliente_a2a.chamar(cli, "auditoria_lote", {"credenciais": [vc, vc]})
    else:
        await cliente_a2a.chamar(cli, "verificar_credencial", {"credencial": vc})
    await cli.close()
    return eventos


def executar() -> dict:
    resultados = {}
    with mcp_http(18001):
        for modo in ("auto", "legacy"):
            arq = caminho(f"e2_trafego_mcp_http_{modo}.jsonl")
            with proxy("http://127.0.0.1:18001", 19001, arq):
                asyncio.run(_mcp_http("http://127.0.0.1:19001/mcp", modo))
            regs = [r for r in ler_jsonl(arq) if r["caminho"] != "/saude"]
            nome = "MCP HTTP (2026-07-28, sem handshake)" if modo == "auto" else "MCP HTTP (legado, initialize)"
            resultados[nome] = _resumir(regs)

    arq = caminho("e2_trafego_mcp_stdio.jsonl")
    asyncio.run(_mcp_stdio(arq))
    msgs = ler_jsonl(arq)
    resultados["MCP stdio"] = {
        "mensagens_jsonrpc": len(msgs),
        "bytes_enviados": sum(m["bytes"] for m in msgs if m["direcao"] == "cliente->servidor"),
        "bytes_recebidos": sum(m["bytes"] for m in msgs if m["direcao"] == "servidor->cliente"),
        "sequencia": [f"{m['direcao']}: {m['msg'].get('method') or ('resposta id=' + str(m['msg'].get('id')))}" for m in msgs if isinstance(m["msg"], dict)],
    }

    # O Agent Card precisa anunciar a URL do proxy, senao o cliente o contornaria.
    for streaming in (False, True):
        sufixo = "task_streaming" if streaming else "unario"
        arq = caminho(f"e2_trafego_a2a_{sufixo}.jsonl")
        with a2a(18003, env={"LAB_A2A_URL_PUBLICA": "http://127.0.0.1:19002/"}), proxy("http://127.0.0.1:18003", 19002, arq):
            eventos = asyncio.run(_a2a("http://127.0.0.1:19002", streaming))
        regs = [r for r in ler_jsonl(arq) if r["caminho"] != "/saude"]
        nome = "A2A JSON-RPC (Task longa via SSE)" if streaming else "A2A JSON-RPC (unario)"
        resultados[nome] = _resumir(regs)
        if streaming:
            resultados[nome]["eventos_da_task"] = [
                next(iter(e)) + (f": {e[next(iter(e))].get('status', {}).get('state')}" if "status" in e[next(iter(e))] else "")
                for e in eventos
            ]
            salvar_json("e2_a2a_eventos_task.json", eventos)

    salvar_json("e2_resumo_trafego.json", resultados)
    return resultados


if __name__ == "__main__":
    print(json.dumps(executar(), indent=2, ensure_ascii=False))
    sys.exit(0)
