"""Agente A2A do laboratorio (A2A Protocol 1.0, binding JSON-RPC).

Expoe o MESMO nucleo de credenciais do servidor MCP, agora como "skills" de um
agente. O Agent Card publicado em /.well-known/agent-card.json e assinado (JWS
ES256), para permitir ao cliente verificar a autenticidade do agente.

Contrato de mensagem (deterministico, sem LLM, para medir so o protocolo):
    Part de dados (application/json): {"skill": "<id>", "args": {...}}

Skills:
    emitir_credencial, verificar_credencial, hash_sha256  -> resposta imediata (Message)
    auditoria_lote -> cria uma Task com ciclo de vida (working -> artifact -> completed)
    executar_delegado -> acao delegada com registro no ledger (so com LAB_CONTRATO_ACC; ver core/execucao_delegada.py)

Uso:
    python a2a_agent/agent.py --port 18002
    LAB_A2A_TOKEN=segredo python a2a_agent/agent.py   # exige Bearer token no RPC
"""

from __future__ import annotations

import argparse
import asyncio
import hmac
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import uvicorn  # noqa: E402
from a2a.helpers.proto_helpers import (  # noqa: E402
    get_data_parts,
    new_data_part,
    new_message,
    new_task_from_user_message,
    new_text_message,
)
from a2a.server.agent_execution import AgentExecutor, RequestContext  # noqa: E402
from a2a.server.events.event_queue_v2 import EventQueue  # noqa: E402
from a2a.server.request_handlers import DefaultRequestHandler  # noqa: E402
from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes  # noqa: E402
from a2a.server.tasks import InMemoryTaskStore, TaskUpdater  # noqa: E402
from a2a.types import (  # noqa: E402
    AgentCapabilities,
    AgentCard,
    AgentInterface,
    AgentProvider,
    AgentSkill,
    HTTPAuthSecurityScheme,
    SecurityRequirement,
    SecurityScheme,
    StringList,
)
from a2a.utils.signing import create_agent_card_signer  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from starlette.applications import Starlette  # noqa: E402
from starlette.middleware.base import BaseHTTPMiddleware  # noqa: E402
from starlette.requests import Request  # noqa: E402
from starlette.responses import JSONResponse  # noqa: E402
from starlette.routing import Route  # noqa: E402

from core import credenciais, rastreabilidade  # noqa: E402

SKILLS_IMEDIATAS = {
    "emitir_credencial": lambda a: credenciais.emitir_credencial(a["sujeito"], a["atributo"], a["valor"]),
    "verificar_credencial": lambda a: credenciais.verificar_credencial(a["credencial"]),
    "hash_sha256": lambda a: credenciais.hash_sha256(a["texto"]),
}


_ledger: rastreabilidade.Rastreabilidade | None = None


def verificar_com_rastro(credencial: dict) -> dict:
    """Assinatura (off-chain) + estado no ledger (on-chain). O agente registra sua verificacao
    como evento on-chain, deixando rastro de qual agente verificou o que, e quando."""
    global _ledger
    if _ledger is None:
        _ledger = rastreabilidade.Rastreabilidade("verificador")
    assinatura = credenciais.verificar_credencial(credencial)
    on_chain = _ledger.consultar(credencial)
    problemas = []
    if not assinatura["valida"]:
        problemas.append("assinatura invalida")
    if on_chain["estado"] == "INEXISTENTE":
        problemas.append("nao ancorada no ledger")
    elif on_chain["estado"] == "REVOGADA":
        problemas.append("revogada pelo emissor")
    elif on_chain["did_confere"] is False:
        problemas.append("did do emissor diverge do registro on-chain")
    valida = not problemas
    evento = None
    if on_chain["estado"] != "INEXISTENTE":  # so e possivel registrar evento de credencial ancorada
        tipo = "VERIFICADA_OK" if valida else "VERIFICACAO_FALHOU:" + ",".join(problemas)
        evento = _ledger.registrar_evento(credencial, tipo)
    return {
        "valida": valida,
        "problemas": problemas,
        "assinatura": assinatura,
        "ledger": on_chain,
        "evento_registrado": {k: evento[k] for k in ("tx", "bloco") if k in evento} if evento else None,
    }


_agente_b = None


async def executar_delegado(args: dict) -> dict:
    """Agente da organizacao B: confere a cadeia (local e no ledger), registra a intencao e aciona a ferramenta
    da organizacao C pelo MCP. A cadeia chega como JWS compactos, nunca como objeto (R6)."""
    global _agente_b
    from mcp import Client

    from core.execucao_delegada import AgenteB

    if _agente_b is None:
        _agente_b = await asyncio.to_thread(AgenteB, os.environ.get("LAB_ORG", "B"))
    t0 = time.perf_counter()
    prep = await asyncio.to_thread(_agente_b.preparar, args)
    if not prep["ok"]:
        return {**prep, "ms_agente_b": round((time.perf_counter() - t0) * 1000, 2)}
    t1 = time.perf_counter()
    async with Client(os.environ["LAB_MCP_URL"], cache=None) as mcp:
        r = await mcp.call_tool("executar_acao", prep["chamada_mcp"])
    res = r.structured_content or {}
    return {"ok": bool(res.get("ok")), "etapa": "ferramenta_c" if not res.get("ok") else "concluida",
            "motivo": res.get("motivo"), "nu": prep["nu"], "sal_req": prep["sal_req"], "intencao": prep["intencao"],
            "ferramenta": res, "ms_agente_b": round((t1 - t0) * 1000, 2),
            "ms_chamada_mcp": round((time.perf_counter() - t1) * 1000, 2)}


class CredenciaisExecutor(AgentExecutor):
    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        dados = get_data_parts(context.message.parts) if context.message else []
        if not dados or not isinstance(dados[0], dict) or "skill" not in dados[0]:
            await event_queue.enqueue_event(
                new_text_message('Envie um Part de dados: {"skill": "...", "args": {...}}', context_id=context.context_id)
            )
            return
        skill, args = dados[0]["skill"], dados[0].get("args", {})

        if skill in SKILLS_IMEDIATAS:
            try:
                resultado = SKILLS_IMEDIATAS[skill](args)
            except (KeyError, TypeError) as e:
                resultado = {"erro": f"argumentos invalidos: {e}"}
            await event_queue.enqueue_event(
                new_message([new_data_part(resultado, "application/json")], context_id=context.context_id)
            )
            return

        if skill == "verificar_com_rastro" and rastreabilidade.configurado():
            # web3 e sincrono e espera o bloco: roda fora do event loop do agente
            resultado = await asyncio.to_thread(verificar_com_rastro, args.get("credencial", {}))
            await event_queue.enqueue_event(
                new_message([new_data_part(resultado, "application/json")], context_id=context.context_id)
            )
            return

        if skill == "executar_delegado" and os.environ.get("LAB_CONTRATO_ACC"):
            resultado = await executar_delegado(args)
            await event_queue.enqueue_event(
                new_message([new_data_part(resultado, "application/json")], context_id=context.context_id)
            )
            return

        if skill == "auditoria_lote":
            # Fluxo de longa duracao: e aqui que o modelo de Task do A2A se diferencia do MCP.
            task = context.current_task or new_task_from_user_message(context.message)
            await event_queue.enqueue_event(task)
            up = TaskUpdater(event_queue, task.id, task.context_id)
            await up.start_work(new_text_message("auditando lote...", context_id=task.context_id, task_id=task.id))
            relatorio = []
            for i, cred in enumerate(args.get("credenciais", [])):
                await asyncio.sleep(0.05)  # simula trabalho
                relatorio.append({"indice": i, **credenciais.verificar_credencial(cred)})
            await up.add_artifact([new_data_part({"relatorio": relatorio}, "application/json")], name="relatorio-auditoria")
            await up.complete()
            return

        await event_queue.enqueue_event(new_text_message(f"skill desconhecida: {skill}", context_id=context.context_id))

    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        up = TaskUpdater(event_queue, context.task_id, context.context_id)
        await up.cancel()


def _chave_card() -> ec.EllipticCurvePrivateKey:
    chave = credenciais.carregar_ou_criar_pem(
        credenciais.DIR_CHAVES / "agent_card_es256.pem", lambda: ec.generate_private_key(ec.SECP256R1())
    )
    pub = credenciais.DIR_CHAVES / "agent_card_es256.pub.pem"
    if not pub.exists():
        pub.write_bytes(chave.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return chave


def construir_card(url_publica: str, exige_token: bool) -> AgentCard:
    skill = lambda id_, desc, ex: AgentSkill(  # noqa: E731
        id=id_, name=id_, description=desc, tags=["ssi", "credenciais"], examples=[ex],
        input_modes=["application/json"], output_modes=["application/json"],
    )
    card = AgentCard(
        name="lab-credenciais-agente",
        description="Agente A2A que emite e verifica credenciais SSI (did:key, Ed25519).",
        version="1.0.0",
        provider=AgentProvider(organization="Laboratorio MCP vs A2A", url="https://github.com/"),
        supported_interfaces=[AgentInterface(url=url_publica, protocol_binding="JSONRPC", protocol_version="1.0")],
        capabilities=AgentCapabilities(streaming=True, push_notifications=False),
        default_input_modes=["application/json"],
        default_output_modes=["application/json"],
        skills=[
            skill("emitir_credencial", "Emite credencial assinada para um sujeito.", '{"skill":"emitir_credencial","args":{"sujeito":"did:example:1","atributo":"curso","valor":"ADS"}}'),
            skill("verificar_credencial", "Verifica a assinatura de uma credencial.", '{"skill":"verificar_credencial","args":{"credencial":{}}}'),
            skill("hash_sha256", "Calcula SHA-256 de um texto.", '{"skill":"hash_sha256","args":{"texto":"ola"}}'),
            skill("auditoria_lote", "Audita um lote de credenciais como Task de longa duracao.", '{"skill":"auditoria_lote","args":{"credenciais":[]}}'),
        ],
    )
    if rastreabilidade.configurado():
        card.skills.append(skill(
            "verificar_com_rastro",
            "Verifica assinatura E estado no ledger Besu (ancorada, nao revogada) e registra a verificacao on-chain.",
            '{"skill":"verificar_com_rastro","args":{"credencial":{}}}',
        ))
    if os.environ.get("LAB_CONTRATO_ACC"):
        card.skills.append(skill(
            "executar_delegado",
            "Executa uma acao delegada: confere a cadeia de credenciais (JWS) no ledger, registra a intencao e "
            "aciona a ferramenta da organizacao executora via MCP.",
            '{"skill":"executar_delegado","args":{"cadeia":["<JWS D_n>","<JWS D_1>"],"capacidade":"emitir_pedido",'
            '"pedido":{},"org_exec":"C"}}',
        ))
    if exige_token:
        card.security_schemes["bearer"].CopyFrom(
            SecurityScheme(http_auth_security_scheme=HTTPAuthSecurityScheme(scheme="Bearer", description="token estatico do lab"))
        )
        card.security_requirements.append(SecurityRequirement(schemes={"bearer": StringList(list=[])}))
    assinar = create_agent_card_signer(
        signing_key=_chave_card(),
        protected_header={"kid": "lab-card-es256", "alg": "ES256", "jku": None, "typ": "JOSE"},
    )
    return assinar(card)


class BearerNoRPC(BaseHTTPMiddleware):
    """Exige Bearer token no endpoint RPC; o Agent Card continua publico (descoberta)."""

    def __init__(self, app, token: str):
        super().__init__(app)
        self._token = token

    async def dispatch(self, request: Request, call_next):
        if request.method == "POST":
            auth = request.headers.get("authorization", "")
            if not (auth.startswith("Bearer ") and hmac.compare_digest(auth[7:], self._token)):
                return JSONResponse({"erro": "nao autorizado"}, status_code=401, headers={"WWW-Authenticate": "Bearer"})
        return await call_next(request)


def construir_app(port: int, host: str) -> Starlette:
    token = os.environ.get("LAB_A2A_TOKEN")
    publico = os.environ.get("LAB_A2A_URL_PUBLICA") or f"http://{'127.0.0.1' if host in ('0.0.0.0', '::') else host}:{port}/"
    card = construir_card(publico, bool(token))
    handler = DefaultRequestHandler(agent_executor=CredenciaisExecutor(), task_store=InMemoryTaskStore(), agent_card=card)

    async def saude(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "servico": "a2a", "emissor": credenciais.DID_EMISSOR})

    rotas = [*create_agent_card_routes(card), *create_jsonrpc_routes(handler, rpc_url="/"), Route("/saude", saude)]
    app = Starlette(routes=rotas)
    if token:
        app.add_middleware(BearerNoRPC, token=token)
    return app


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18002)
    a = ap.parse_args()
    uvicorn.run(construir_app(a.port, a.host), host=a.host, port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
