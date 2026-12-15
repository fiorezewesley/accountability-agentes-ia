"""E1 - Descoberta de capacidades: tools/list (MCP) vs Agent Card (A2A).

Pergunta: o que cada protocolo diz ao cliente ANTES da primeira chamada, e
quem garante o contrato de entrada (protocolo ou aplicacao)?
"""

from __future__ import annotations

import asyncio
import json

import httpx
from mcp import Client

from experimentos.infra import a2a, mcp_http, salvar_json
from clientes import cliente_a2a

P_MCP, P_A2A = 18001, 18002


async def _executar() -> dict:
    url_mcp = f"http://127.0.0.1:{P_MCP}/mcp"
    async with Client(url_mcp, cache=None) as c:
        tools = (await c.list_tools()).tools
        recursos = (await c.list_resources()).resources
        prompts = (await c.list_prompts()).prompts
        mcp_desc = {
            "protocol_version": c.protocol_version,
            "server_info": c.server_info.model_dump(mode="json", exclude_none=True),
            "capabilities": c.server_capabilities.model_dump(mode="json", exclude_none=True),
            "tools": [t.model_dump(mode="json", exclude_none=True) for t in tools],
            "resources": [r.model_dump(mode="json", exclude_none=True) for r in recursos],
            "prompts": [p.model_dump(mode="json", exclude_none=True) for p in prompts],
        }
        # Contrato aplicado pelo protocolo: argumento com tipo errado
        errado = await c.call_tool("hash_sha256", {"texto": 12345})
        faltando = await c.call_tool("emitir_credencial", {"sujeito": "x"})
        mcp_validacao = {
            "tipo_errado": {"is_error": errado.is_error, "conteudo": [x.model_dump(mode="json") for x in errado.content]},
            "argumento_faltando": {"is_error": faltando.is_error, "conteudo": [x.model_dump(mode="json") for x in faltando.content]},
        }

    card = httpx.get(f"http://127.0.0.1:{P_A2A}/.well-known/agent-card.json").json()
    cli = await cliente_a2a.abrir(f"http://127.0.0.1:{P_A2A}")

    async def tentar(skill, args):
        try:
            return {"resultado": (await cliente_a2a.chamar(cli, skill, args))[0]}
        except Exception as e:  # noqa: BLE001 - registramos o erro como evidencia
            return {"excecao": type(e).__name__, "mensagem": str(e)}

    r_errado = await tentar("hash_sha256", {"texto": 12345})
    r_faltando = await tentar("emitir_credencial", {"sujeito": "x"})
    a2a_validacao = {"tipo_errado": r_errado, "argumento_faltando": r_faltando}

    salvar_json("e1_mcp_descoberta.json", mcp_desc)
    salvar_json("e1_a2a_agent_card.json", card)
    salvar_json("e1_validacao_de_contrato.json", {"mcp": mcp_validacao, "a2a": a2a_validacao})

    return {
        "mcp": {
            "versao_protocolo": mcp_desc["protocol_version"],
            "tools": len(tools),
            "resources": len(recursos),
            "prompts": len(prompts),
            "tools_com_input_schema": sum(1 for t in tools if t.input_schema),
            "tools_com_output_schema": sum(1 for t in tools if t.output_schema),
            "bytes_descricao": len(json.dumps(mcp_desc["tools"])),
            "rejeita_tipo_errado": mcp_validacao["tipo_errado"]["is_error"],
            "rejeita_argumento_faltando": mcp_validacao["argumento_faltando"]["is_error"],
        },
        "a2a": {
            "versao_protocolo": card["supportedInterfaces"][0].get("protocolVersion"),
            "skills": len(card["skills"]),
            "skills_com_input_schema": 0,  # AgentSkill nao tem campo de schema; so modes/examples
            "card_assinado": bool(card.get("signatures")),
            "bytes_card": len(json.dumps(card)),
            "resposta_tipo_errado": r_errado,
            "resposta_argumento_faltando": r_faltando,
        },
    }


def executar() -> dict:
    with mcp_http(P_MCP), a2a(P_A2A):
        return asyncio.run(_executar())


if __name__ == "__main__":
    print(json.dumps(executar(), indent=2, ensure_ascii=False))
