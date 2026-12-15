"""Proxy reverso HTTP que grava cada troca (requisicao + resposta) em JSONL.

Neutro em relacao ao protocolo: o mesmo proxy e colocado na frente do servidor
MCP e do agente A2A, entao bytes e round-trips sao medidos da mesma forma.

    python ferramentas/proxy_gravador.py --alvo http://127.0.0.1:18001 --porta 19001 --saida trafego.jsonl
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import StreamingResponse
from starlette.routing import Route

HEADERS_INTERESSANTES = {
    "content-type", "accept", "authorization", "mcp-session-id", "mcp-protocol-version",
    "mcp-method", "a2a-version", "www-authenticate", "etag", "host", "origin", "content-length",
}


def criar_app(alvo: str, saida: Path) -> Starlette:
    cliente = httpx.AsyncClient(base_url=alvo, timeout=None)
    seq = {"n": 0}

    def _texto(b: bytes) -> object:
        t = b.decode("utf-8", "replace")
        try:
            return json.loads(t)
        except ValueError:
            return t

    async def encaminhar(request: Request):
        corpo = await request.body()
        cab = {k: v for k, v in request.headers.items() if k.lower() not in ("host", "content-length")}
        t0 = time.perf_counter()
        req = cliente.build_request(request.method, request.url.path + (f"?{request.url.query}" if request.url.query else ""), headers=cab, content=corpo)
        resp = await cliente.send(req, stream=True)
        seq["n"] += 1
        n = seq["n"]

        async def gerar():
            pedacos = []
            try:
                async for ch in resp.aiter_raw():
                    pedacos.append(ch)
                    yield ch
            finally:
                await resp.aclose()
                corpo_resp = b"".join(pedacos)
                reg = {
                    "seq": n,
                    "metodo_http": request.method,
                    "caminho": request.url.path,
                    "req_headers": {k: ("Bearer ***" if k.lower() == "authorization" else v) for k, v in request.headers.items() if k.lower() in HEADERS_INTERESSANTES},
                    "req_bytes": len(corpo),
                    "req_corpo": _texto(corpo) if corpo else None,
                    "status": resp.status_code,
                    "resp_headers": {k: v for k, v in resp.headers.items() if k.lower() in HEADERS_INTERESSANTES},
                    "resp_bytes": len(corpo_resp),
                    "resp_corpo": _texto(corpo_resp) if corpo_resp else None,
                    "duracao_ms": round((time.perf_counter() - t0) * 1000, 3),
                }
                with saida.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(reg, ensure_ascii=False) + "\n")

        cab_resp = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "transfer-encoding", "content-encoding")}
        return StreamingResponse(gerar(), status_code=resp.status_code, headers=cab_resp)

    return Starlette(routes=[Route("/{caminho:path}", encaminhar, methods=["GET", "POST", "DELETE", "PUT", "OPTIONS"])])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--alvo", required=True)
    ap.add_argument("--porta", type=int, required=True)
    ap.add_argument("--saida", required=True)
    a = ap.parse_args()
    saida = Path(a.saida)
    saida.parent.mkdir(parents=True, exist_ok=True)
    saida.write_text("")
    uvicorn.run(criar_app(a.alvo, saida), host="127.0.0.1", port=a.porta, log_level="warning")


if __name__ == "__main__":
    main()
