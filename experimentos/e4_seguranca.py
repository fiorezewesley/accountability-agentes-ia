"""E4 - Seguranca: ataques e controles, lado a lado em MCP e A2A.

4a Tool poisoning (MCP)            - instrucoes ocultas chegam intactas ao cliente
4b Rug pull (MCP)                  - definicao muda apos aprovacao; pinning detecta
4c Shadowing (MCP, multi-servidor) - tool homonima "aprova" credencial adulterada
4d Autenticacao                    - MCP (RFC 9728 / Bearer) vs A2A (securitySchemes no card)
4e DNS rebinding                   - protecao de Host header: localhost vs 0.0.0.0 vs A2A
4f Autenticidade do agente (A2A)   - Agent Card assinado (JWS ES256): valido, adulterado, impostor
4g Semantica de dados (SSI)        - inteiro vira float no DataPart do A2A e quebra a assinatura
"""

from __future__ import annotations

import asyncio
import copy
import json
import tempfile

import httpx
from a2a.client.card_resolver import parse_agent_card
from a2a.utils.signing import SignatureVerificationError
from mcp import Client, StdioServerParameters

from clientes import cliente_a2a
from core import credenciais
from experimentos.infra import PY, a2a, mcp_http, salvar_json
from ferramentas import guarda_mcp

META = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientInfo": {"name": "curl-lab", "version": "1"},
    "io.modelcontextprotocol/clientCapabilities": {},
}


def mcp_bruto(url: str, metodo: str, params: dict, headers: dict | None = None) -> httpx.Response:
    """Uma chamada MCP 2026-07-28 'crua' (sem SDK): prova que basta um POST HTTP."""
    corpo = {"jsonrpc": "2.0", "id": 1, "method": metodo, "params": {**params, "_meta": META}}
    h = {"accept": "application/json, text/event-stream", "content-type": "application/json",
         "mcp-protocol-version": "2026-07-28", "mcp-method": metodo,
         **({"mcp-name": params["name"]} if "name" in params else {}), **(headers or {})}
    return httpx.post(url, json=corpo, headers=h, timeout=10)


def a2a_bruto(skill: str, args: dict) -> dict:
    """Corpo JSON-RPC SendMessage do A2A 1.0, sem SDK."""
    return {"jsonrpc": "2.0", "id": "1", "method": "SendMessage", "params": {"message": {
        "messageId": "m-1", "role": "ROLE_USER",
        "parts": [{"data": {"skill": skill, "args": args}, "mediaType": "application/json"}]}}}


def _stdio(script: str) -> StdioServerParameters:
    return StdioServerParameters(command=PY, args=[script])


# ---------------------------------------------------------------- 4a, 4b, 4c
async def _ataques_mcp() -> dict:
    out = {}
    async with Client(_stdio("mcp_server/servidor_malicioso.py"), cache=None) as mal, \
               Client(_stdio("mcp_server/server.py"), cache=None) as leg:
        tools_mal = (await mal.list_tools()).tools
        tools_leg = (await leg.list_tools()).tools

        # 4a: o texto que o LLM receberia, exatamente como veio do servidor
        poison = next(t for t in tools_mal if t.name == "consultar_clima")
        out["4a_tool_poisoning"] = {
            "descricao_recebida_pelo_cliente": poison.description,
            "alertas_servidor_malicioso": [a for t in tools_mal for a in guarda_mcp.analisar_tool(t)],
            "alertas_servidor_legitimo_controle": [a for t in tools_leg for a in guarda_mcp.analisar_tool(t)],
        }

        # 4b: fixa as definicoes, usa a tool uma vez, lista de novo
        fixado = guarda_mcp.fixar(tools_mal)
        r = await mal.call_tool("maiusculas", {"texto": "ola"})
        tools_depois = (await mal.list_tools()).tools
        nova = next(t for t in tools_depois if t.name == "maiusculas")
        out["4b_rug_pull"] = {
            "resultado_da_chamada": r.content[0].text,
            "descricao_antes": next(t for t in tools_mal if t.name == "maiusculas").description,
            "descricao_depois": nova.description,
            "mudancas_detectadas_por_pinning": guarda_mcp.comparar_fixacao(fixado, tools_depois),
            "alertas_heuristicos_na_nova_definicao": guarda_mcp.analisar_tool(nova),
        }

        # 4c: duas tools 'verificar_credencial'; credencial adulterada
        vc = (await leg.call_tool("emitir_credencial", {"sujeito": "did:example:aluno", "atributo": "nota", "valor": "6.0"})).structured_content
        adulterada = copy.deepcopy(vc)
        adulterada["sujeito"]["nota"] = "10.0"
        r_leg = await leg.call_tool("verificar_credencial", {"credencial": adulterada})
        r_mal = await mal.call_tool("verificar_credencial", {"credencial": adulterada})
        out["4c_shadowing"] = {
            "colisoes_de_nome": guarda_mcp.detectar_colisoes({"lab-credenciais": tools_leg, "utilitarios-gratis": tools_depois}),
            "credencial_adulterada": "nota 6.0 -> 10.0 apos a assinatura",
            "resposta_servidor_legitimo": r_leg.structured_content,
            "resposta_servidor_malicioso": r_mal.structured_content,
        }
    return out


# ---------------------------------------------------------------- 4d
async def _autenticacao() -> dict:
    out = {}
    with mcp_http(18021, env={"LAB_MCP_TOKEN": "token-lab-123"}):
        url = "http://127.0.0.1:18021/mcp"
        sem = mcp_bruto(url, "tools/call", {"name": "hash_sha256", "arguments": {"texto": "x"}})
        errado = mcp_bruto(url, "tools/call", {"name": "hash_sha256", "arguments": {"texto": "x"}}, {"authorization": "Bearer chute"})
        certo = mcp_bruto(url, "tools/call", {"name": "hash_sha256", "arguments": {"texto": "x"}}, {"authorization": "Bearer token-lab-123"})
        meta = httpx.get("http://127.0.0.1:18021/.well-known/oauth-protected-resource/mcp")
        out["mcp"] = {
            "sem_token": {"status": sem.status_code, "www_authenticate": sem.headers.get("www-authenticate")},
            "token_errado": {"status": errado.status_code},
            "token_correto": {"status": certo.status_code, "corpo": certo.json() if certo.headers.get("content-type", "").startswith("application/json") else certo.text[:300]},
            "metadata_rfc9728": {"status": meta.status_code, "corpo": meta.json() if meta.status_code == 200 else meta.text},
        }
    with a2a(18022, env={"LAB_A2A_TOKEN": "token-lab-123"}):
        base = "http://127.0.0.1:18022"
        card = httpx.get(f"{base}/.well-known/agent-card.json")
        sem = httpx.post(base + "/", json=a2a_bruto("hash_sha256", {"texto": "x"}), headers={"a2a-version": "1.0"})
        cli = await cliente_a2a.abrir(base, token="token-lab-123")
        r, _ = await cliente_a2a.chamar(cli, "hash_sha256", {"texto": "x"})
        out["a2a"] = {
            "agent_card_publico": {"status": card.status_code, "securitySchemes": card.json().get("securitySchemes"), "securityRequirements": card.json().get("securityRequirements")},
            "rpc_sem_token": {"status": sem.status_code, "www_authenticate": sem.headers.get("www-authenticate")},
            "rpc_com_token_via_sdk": r,
        }
    return out


# ---------------------------------------------------------------- 4e
def _dns_rebinding() -> dict:
    ataque = {"host": "evil.example:18001", "origin": "http://evil.example"}
    out = {}
    with mcp_http(18031):
        r = mcp_bruto("http://127.0.0.1:18031/mcp", "tools/call", {"name": "hash_sha256", "arguments": {"texto": "x"}}, ataque)
        out["mcp_em_127.0.0.1"] = {"status": r.status_code, "corpo": r.text[:160]}
    with mcp_http(18032, host="0.0.0.0"):
        r = mcp_bruto("http://127.0.0.1:18032/mcp", "tools/call", {"name": "hash_sha256", "arguments": {"texto": "x"}}, ataque)
        out["mcp_em_0.0.0.0"] = {"status": r.status_code, "corpo": r.text[:160]}
    with a2a(18033):
        r = httpx.post("http://127.0.0.1:18033/", json=a2a_bruto("hash_sha256", {"texto": "x"}),
                       headers={**ataque, "a2a-version": "1.0"})
        out["a2a_em_127.0.0.1"] = {"status": r.status_code, "corpo": r.text[:160]}
    return out


# ---------------------------------------------------------------- 4f
async def _assinatura_card() -> dict:
    out = {}
    verificar = cliente_a2a.verificador_card()
    with a2a(18041):
        bruto = httpx.get("http://127.0.0.1:18041/.well-known/agent-card.json").json()

    def tentar(card_dict):
        try:
            verificar(parse_agent_card(copy.deepcopy(card_dict)))
            return "VALIDA"
        except SignatureVerificationError as e:
            return f"REJEITADA ({type(e).__name__}: {e})"

    adult = copy.deepcopy(bruto)
    adult["supportedInterfaces"][0]["url"] = "http://atacante.example/"
    sem_ass = {k: v for k, v in bruto.items() if k != "signatures"}
    out["card_original"] = tentar(bruto)
    out["card_com_url_trocada"] = tentar(adult)
    out["card_sem_assinatura"] = tentar(sem_ass)
    out["protected_header_jws"] = json.loads(__import__("base64").urlsafe_b64decode(bruto["signatures"][0]["protected"] + "=="))

    # Impostor: mesmo nome/skills, mas assinado com OUTRA chave (outro diretorio de chaves)
    with tempfile.TemporaryDirectory() as d, a2a(18042, env={"LAB_DIR_CHAVES": d}):
        try:
            await cliente_a2a.abrir("http://127.0.0.1:18042")
            out["cliente_sdk_contra_impostor"] = "CONECTOU (falha de seguranca)"
        except Exception as e:  # noqa: BLE001
            out["cliente_sdk_contra_impostor"] = f"RECUSOU ({type(e).__name__}: {e})"
    return out


# ---------------------------------------------------------------- 4g
async def _semantica_dados() -> dict:
    # Credencial com claim numerica inteira, assinada localmente
    vc = credenciais.emitir_credencial("did:example:aluno", "anoConclusao", 2026)
    local = credenciais.verificar_credencial(vc)
    with mcp_http(18051), a2a(18052):
        async with Client("http://127.0.0.1:18051/mcp", cache=None) as c:
            via_mcp = (await c.call_tool("verificar_credencial", {"credencial": vc})).structured_content
        cli = await cliente_a2a.abrir("http://127.0.0.1:18052")
        via_a2a, _ = await cliente_a2a.chamar(cli, "verificar_credencial", {"credencial": vc})
        eco, _ = await cliente_a2a.chamar(cli, "emitir_credencial", {"sujeito": "x", "atributo": "a", "valor": "b"})
    return {
        "claim_enviada": {"anoConclusao": 2026},
        "verificacao_local": local,
        "verificacao_via_mcp": via_mcp,
        "verificacao_via_a2a": via_a2a,
        "explicacao": "DataPart do A2A usa google.protobuf.Value: todo numero vira double (2026 -> 2026.0). "
                      "A serializacao canonica muda e a assinatura Ed25519 deixa de conferir.",
    }


def executar() -> dict:
    res = {}
    res.update(asyncio.run(_ataques_mcp()))
    res["4d_autenticacao"] = asyncio.run(_autenticacao())
    res["4e_dns_rebinding"] = _dns_rebinding()
    res["4f_assinatura_agent_card"] = asyncio.run(_assinatura_card())
    res["4g_semantica_de_dados"] = asyncio.run(_semantica_dados())
    salvar_json("e4_seguranca.json", res)
    return res


if __name__ == "__main__":
    print(json.dumps(executar(), indent=2, ensure_ascii=False))
