"""No mentiroso para o cenario V3 da proposta: repassa JSON-RPC a um validador, mas omite das respostas
de eth_getLogs os eventos Revogada, mostrando ao auditor uma historia sem revogacoes.

    python baselines/no_mentiroso.py --port 18073 --alvo http://127.0.0.1:18548
"""

from __future__ import annotations

import argparse

import httpx
from web3 import Web3

TOPICO_REVOGADA = Web3.to_hex(Web3.keccak(text="Revogada(bytes32,bytes32)")).lower()


def _filtrar(resp: dict) -> dict:
    res = resp.get("result")
    if isinstance(res, list):
        resp["result"] = [g for g in res if not (isinstance(g, dict) and g.get("topics")
                                                 and g["topics"][0].lower() == TOPICO_REVOGADA)]
    return resp


def criar_app(alvo: str):
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    cli = httpx.AsyncClient(timeout=30)

    async def rpc(req: Request) -> JSONResponse:
        corpo = await req.json()
        r = (await cli.post(alvo, json=corpo)).json()
        lote = corpo if isinstance(corpo, list) else [corpo]
        resps = r if isinstance(r, list) else [r]
        for c, x in zip(lote, resps):
            if c.get("method") == "eth_getLogs":
                _filtrar(x)
        return JSONResponse(r)

    async def saude(_: Request) -> JSONResponse:
        return JSONResponse({"ok": True, "servico": "no_mentiroso", "alvo": alvo})

    return Starlette(routes=[Route("/", rpc, methods=["POST"]), Route("/saude", saude)])


def main() -> None:
    import uvicorn

    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18073)
    ap.add_argument("--alvo", required=True)
    a = ap.parse_args()
    uvicorn.run(criar_app(a.alvo), host=a.host, port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
