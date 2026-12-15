"""Cliente A2A reutilizavel pelos experimentos."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

import httpx
from a2a.client import ClientConfig, create_client
from a2a.helpers.proto_helpers import get_data_parts, new_data_part
from a2a.types import Message, Role, SendMessageRequest
from a2a.utils.signing import create_signature_verifier
from google.protobuf.json_format import MessageToDict

RAIZ = Path(__file__).resolve().parent.parent


def verificador_card(pub_pem: Path | None = None):
    """Verificador de assinatura do Agent Card com chave publica conhecida (pinning)."""
    pub = (pub_pem or RAIZ / ".chaves" / "agent_card_es256.pub.pem").read_bytes()
    return create_signature_verifier(lambda kid, jku: pub, algorithms=["ES256"])


async def abrir(url: str, token: str | None = None, verificar_assinatura: bool = True, streaming: bool = False, httpx_client=None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    hc = httpx_client or httpx.AsyncClient(headers=headers, timeout=30)
    cfg = ClientConfig(streaming=streaming, httpx_client=hc)
    return await create_client(
        url,
        client_config=cfg,
        signature_verifier=verificador_card() if verificar_assinatura else None,
    )


def requisicao(skill: str, args: dict[str, Any]) -> SendMessageRequest:
    msg = Message(role=Role.ROLE_USER, message_id=str(uuid.uuid4()), parts=[new_data_part({"skill": skill, "args": args}, "application/json")])
    return SendMessageRequest(message=msg)


async def chamar(cliente, skill: str, args: dict[str, Any]) -> tuple[Any, list[dict]]:
    """Envia a skill e devolve (resultado_dados, eventos_recebidos_como_dict)."""
    eventos, dados = [], None
    async for ev in cliente.send_message(requisicao(skill, args)):
        d = MessageToDict(ev)
        eventos.append(d)
        if ev.HasField("message"):
            partes = get_data_parts(ev.message.parts)
            dados = partes[0] if partes else None
        elif ev.HasField("task") and ev.task.artifacts:
            partes = get_data_parts(ev.task.artifacts[-1].parts)
            dados = partes[0] if partes else dados
        elif ev.HasField("artifact_update"):
            partes = get_data_parts(ev.artifact_update.artifact.parts)
            dados = partes[0] if partes else dados
    return dados, eventos
