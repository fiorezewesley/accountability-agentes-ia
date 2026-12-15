"""Linha de base B2: registros assinados por organizacao, sem consenso (artigo SBRC, Q3).

Cada organizacao mantem o proprio log somente-acrescimo: cada entrada e assinada com a chave Ed25519
da organizacao e encadeada pelo resumo da anterior (Schneier e Kelsey, 1999). A cada T_PUB segundos a
organizacao publica a cabeca assinada (tamanho, raiz de Merkle no formato do RFC 6962), que monitores
coletam (Crosby e Wallach, 2009). Nao ha regras aplicadas na escrita: cada organizacao escreve o que
quiser no proprio log, e as violacoes so aparecem na auditoria posterior.

A organizacao controla o proprio armazenamento e a propria chave; as rotas /adm/* representam isso
(reescrever, apagar e mostrar historias diferentes a auditores diferentes), para os cenarios V1 a V3.
Um unico processo hospeda os logs de todas as organizacoes, cada um com chave e arquivo proprios.

    python baselines/b2_logs.py --port 18072 --dir evidencias/_b2 --orgs 0xa..,0xb..
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey  # noqa: E402

from core import merkle  # noqa: E402
from core.credenciais import _b64u, _b64u_dec  # noqa: E402

T_PUB = float(os.environ.get("LAB_B2_T_PUB", 5))
ZERO = "0" * 64


def canonico(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def chave_da_org(org: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"b2-chave:{org}".encode()).digest())


def publica_da_org(org: str) -> Ed25519PublicKey:
    """Chaves publicas do consorcio, conhecidas de antemao pelos auditores."""
    return chave_da_org(org).public_key()


def token_da_org(org: str) -> str:
    return hashlib.sha256(f"b2-token:{org}".encode()).hexdigest()


def _sem_sig(e: dict) -> dict:
    return {k: v for k, v in e.items() if k != "sig"}


def assinar(org: str, corpo: dict) -> dict:
    return {**corpo, "sig": _b64u(chave_da_org(org).sign(canonico(corpo)))}


def verificar_assinatura(org: str, e: dict) -> bool:
    try:
        publica_da_org(org).verify(_b64u_dec(e["sig"]), canonico(_sem_sig(e)))
        return True
    except (InvalidSignature, KeyError, ValueError):
        return False


def resumo_entrada(e: dict) -> str:
    return hashlib.sha256(canonico(e)).hexdigest()


def raiz_de(entradas: list[dict]) -> str:
    return merkle.raiz([merkle.folha(canonico(e)) for e in entradas]).hex()


def reencadear(org: str, entradas: list[dict], desde: int) -> list[dict]:
    """Recalcula encadeamento e assinaturas a partir de `desde` (o que a dona do log consegue fazer)."""
    out = entradas[:desde]
    for e in entradas[desde:]:
        corpo = {**_sem_sig(e), "seq": len(out), "prev": resumo_entrada(out[-1]) if out else ZERO}
        out.append(assinar(org, corpo))
    return out


def sth(org: str, entradas: list[dict]) -> dict:
    return assinar(org, {"org": org, "tamanho": len(entradas), "raiz": raiz_de(entradas), "ts": time.time()})


class Log:
    def __init__(self, org: str, arquivo: Path):
        self.org, self.arq = org, arquivo
        self.entradas: list[dict] = []
        self.cabecas: list[dict] = []          # historico de cabecas publicadas
        self.visoes: dict[str, tuple[list[dict], dict]] = {}  # auditor -> (entradas, cabeca) da bifurcacao
        arquivo.write_text("")

    def _persistir(self, tudo: bool = False) -> None:
        if tudo:
            self.arq.write_text("".join(json.dumps(e) + "\n" for e in self.entradas))
            return
        with open(self.arq, "a") as f:
            f.write(json.dumps(self.entradas[-1]) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def anexar(self, op: str, args: dict, ts: float | None) -> dict:
        prev = resumo_entrada(self.entradas[-1]) if self.entradas else ZERO
        e = assinar(self.org, {"org": self.org, "seq": len(self.entradas), "ts": ts if ts is not None else time.time(),
                               "prev": prev, "op": op, "args": args})
        self.entradas.append(e)
        self._persistir()
        return e

    def publicar(self) -> None:
        if not self.entradas:
            return
        ult = self.cabecas[-1] if self.cabecas else None
        r = raiz_de(self.entradas)
        if ult is None or ult["tamanho"] != len(self.entradas) or ult["raiz"] != r:
            self.cabecas.append(sth(self.org, self.entradas))

    def reescrever(self, seq: int, args: dict) -> None:
        self.entradas[seq] = {**self.entradas[seq], "args": args}
        self.entradas = reencadear(self.org, self.entradas, seq)
        self._persistir(tudo=True)

    def remover(self, seq: int) -> None:
        self.entradas = reencadear(self.org, self.entradas[:seq] + self.entradas[seq + 1:], seq)
        self._persistir(tudo=True)

    def bifurcar(self, auditor: str, remover_seq: int) -> None:
        ramo = reencadear(self.org, self.entradas[:remover_seq] + self.entradas[remover_seq + 1:], remover_seq)
        self.visoes[auditor] = (ramo, sth(self.org, ramo))

    def visao(self, auditor: str) -> tuple[list[dict], dict | None]:
        if auditor in self.visoes:
            return self.visoes[auditor]
        return self.entradas, (self.cabecas[-1] if self.cabecas else None)


def criar_app(diretorio: str | Path, orgs: list[str]):
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    d = Path(diretorio)
    d.mkdir(parents=True, exist_ok=True)
    logs = {o: Log(o, d / f"{o[:12]}.jsonl") for o in orgs}
    trava = threading.Lock()

    def publicador() -> None:
        while True:
            time.sleep(T_PUB)
            with trava:
                for lg in logs.values():
                    lg.publicar()

    threading.Thread(target=publicador, daemon=True).start()

    def _autorizado(req: Request, org: str) -> bool:
        return req.headers.get("authorization", "").removeprefix("Bearer ").strip() == token_da_org(org)

    def _log(req: Request) -> Log | None:
        return logs.get(req.path_params["org"])

    async def anexar(req: Request) -> JSONResponse:
        lg = _log(req)
        if lg is None or not _autorizado(req, lg.org):
            return JSONResponse({"ok": False, "motivo": "nao autenticado"}, status_code=401)
        c = await req.json()
        with trava:
            e = lg.anexar(c["op"], c.get("args", {}), c.get("ts"))
        return JSONResponse({"ok": True, "seq": e["seq"], "ts": e["ts"]})

    async def entradas(req: Request) -> JSONResponse:
        lg = _log(req)
        with trava:
            ent, _ = lg.visao(req.headers.get("x-auditor", ""))
            return JSONResponse(list(ent))

    async def cabeca(req: Request) -> JSONResponse:
        lg = _log(req)
        with trava:
            _, cab = lg.visao(req.headers.get("x-auditor", ""))
            return JSONResponse(cab)

    async def adm(req: Request) -> JSONResponse:
        lg = _log(req)
        if lg is None or not _autorizado(req, lg.org):
            return JSONResponse({"ok": False}, status_code=401)
        c, acao = await req.json(), req.path_params["acao"]
        with trava:
            if acao == "reescrever":
                lg.reescrever(int(c["seq"]), c["args"])
            elif acao == "remover":
                lg.remover(int(c["seq"]))
            elif acao == "bifurcar":
                lg.bifurcar(c["auditor"], int(c["remover_seq"]))
            elif acao == "publicar":  # publica ja, sem esperar T_PUB (usado so para encurtar o experimento)
                lg.publicar()
            else:
                return JSONResponse({"ok": False, "motivo": "acao desconhecida"})
        return JSONResponse({"ok": True})

    async def saude(_: Request) -> JSONResponse:
        return JSONResponse({"ok": True, "servico": "b2", "t_pub": T_PUB})

    return Starlette(routes=[
        Route("/log/{org}/anexar", anexar, methods=["POST"]),
        Route("/log/{org}/entradas", entradas),
        Route("/log/{org}/cabeca", cabeca),
        Route("/adm/{org}/{acao}", adm, methods=["POST"]),
        Route("/saude", saude),
    ])


def main() -> None:
    import uvicorn

    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18072)
    ap.add_argument("--dir", required=True)
    ap.add_argument("--orgs", required=True)
    a = ap.parse_args()
    uvicorn.run(criar_app(a.dir, a.orgs.split(",")), host=a.host, port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
