"""Servidor MCP do laboratorio.

Expoe o nucleo de credenciais como Tools MCP, mais um Resource e um Prompt,
para mostrar as tres primitivas do protocolo.

Uso:
    python mcp_server/server.py                      # stdio (VS Code, Inspector)
    python mcp_server/server.py --http --port 18001   # Streamable HTTP em 127.0.0.1
    python mcp_server/server.py --http --host 0.0.0.0  # como no container
    LAB_MCP_TOKEN=segredo python mcp_server/server.py --http   # exige Bearer token
"""

from __future__ import annotations

import argparse
import hmac
import os
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mcp.server import MCPServer  # noqa: E402
from mcp.server.auth.provider import AccessToken  # noqa: E402
from mcp.server.auth.settings import AuthSettings  # noqa: E402
from mcp.server.transport_security import TransportSecuritySettings  # noqa: E402
from pydantic import BaseModel, Field  # noqa: E402
from starlette.requests import Request  # noqa: E402
from starlette.responses import JSONResponse  # noqa: E402

from core import credenciais, rastreabilidade  # noqa: E402


class ResultadoVerificacao(BaseModel):
    valida: bool = Field(description="True se a assinatura confere")
    motivo: str
    emissor: str | None = None


class ResultadoHash(BaseModel):
    algoritmo: str
    hex: str


class TokenFixo:
    """Verificador de Bearer token minimo (substitui um Authorization Server real)."""

    def __init__(self, esperado: str):
        self._esperado = esperado

    async def verify_token(self, token: str) -> AccessToken | None:
        if hmac.compare_digest(token, self._esperado):
            return AccessToken(token=token, client_id="lab-client", scopes=["credenciais"])
        return None


def construir(port: int, host: str) -> MCPServer:
    token = os.environ.get("LAB_MCP_TOKEN")
    extra = {}
    if token:
        publico = "127.0.0.1" if host in ("0.0.0.0", "::") else host
        extra = dict(
            token_verifier=TokenFixo(token),
            auth=AuthSettings(
                issuer_url="http://127.0.0.1:9999",  # AS ficticio; o lab usa token estatico
                resource_server_url=f"http://{publico}:{port}/mcp",
                required_scopes=["credenciais"],
            ),
        )

    mcp = MCPServer(
        "lab-credenciais",
        version="1.0.0",
        instructions="Servidor de credenciais verificaveis (SSI) do laboratorio MCP vs A2A.",
        **extra,
    )

    @mcp.tool(structured_output=True)
    def emitir_credencial(sujeito: str, atributo: str, valor: str) -> dict[str, Any]:
        """Emite uma credencial assinada (Ed25519, emissor did:key) para o sujeito."""
        return credenciais.emitir_credencial(sujeito, atributo, valor)

    @mcp.tool()
    def verificar_credencial(credencial: dict[str, Any]) -> ResultadoVerificacao:
        """Verifica a assinatura de uma credencial emitida por um did:key Ed25519."""
        return ResultadoVerificacao(**credenciais.verificar_credencial(credencial))

    @mcp.tool()
    def hash_sha256(texto: str) -> ResultadoHash:
        """Calcula o SHA-256 de um texto."""
        return ResultadoHash(**credenciais.hash_sha256(texto))

    @mcp.resource("did://emissor")
    def emissor() -> str:
        """Identificador did:key do emissor deste servidor."""
        return credenciais.DID_EMISSOR

    @mcp.prompt()
    def auditar_credencial(credencial_json: str) -> str:
        """Prompt pronto para pedir ao LLM que audite uma credencial."""
        return (
            "Use a tool verificar_credencial na credencial abaixo e explique, em linguagem simples, "
            f"se ela e confiavel e por que:\n\n{credencial_json}"
        )

    if rastreabilidade.configurado():
        # Tools de rastreabilidade on-chain (Besu), registradas so quando LAB_BESU_URL esta definido,
        # para nao alterar a descricao do servidor nos experimentos E1 a E5.
        ledger = rastreabilidade.Rastreabilidade("emissor")

        @mcp.tool(structured_output=True)
        def ancorar_credencial(credencial: dict[str, Any]) -> dict[str, Any]:
            """Registra o hash SHA-256 da credencial na blockchain (Besu), tornando-a rastreavel e revogavel."""
            return ledger.ancorar(credencial)

        @mcp.tool(structured_output=True)
        def revogar_credencial(credencial: dict[str, Any], motivo: str) -> dict[str, Any]:
            """Revoga on-chain uma credencial ancorada por este emissor."""
            return ledger.revogar(credencial, motivo)

        @mcp.tool(structured_output=True)
        def consultar_rastro(credencial: dict[str, Any]) -> dict[str, Any]:
            """Estado on-chain (ATIVA/REVOGADA/INEXISTENTE) e trilha de auditoria completa da credencial."""
            return {**ledger.consultar(credencial), "trilha": ledger.trilha(credencial)}

    if os.environ.get("LAB_CONTRATO_ACC"):
        # Ferramenta da organizacao C no fluxo de acoes delegadas (contrato RegistroAccountability, E10).
        from core.execucao_delegada import FerramentaC

        ferramenta = FerramentaC(os.environ.get("LAB_ORG", "C"))

        @mcp.tool(structured_output=True)
        def executar_acao(nu: str, cadeia: list[str], capacidade: str, pedido: dict[str, Any]) -> dict[str, Any]:
            """Executa uma acao delegada somente se a intencao `nu` estiver registrada no ledger, aberta, destinada
            a esta organizacao, com a mesma capacidade e cadeia de delegacao valida; registra o resultado no ledger."""
            return ferramenta.executar(nu, cadeia, capacidade, pedido)

        @mcp.tool(structured_output=True)
        def consultar_acao(nu: str) -> dict[str, Any]:
            """Estado no ledger da intencao `nu` (delegacao usada, organizacao executora, bloco, capacidade, estado)."""
            return ferramenta.consultar(nu)

    @mcp.custom_route("/saude", methods=["GET"])
    async def saude(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "servico": "mcp", "emissor": credenciais.DID_EMISSOR})

    return mcp


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--http", action="store_true", help="usar Streamable HTTP em vez de stdio")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18001)
    a = ap.parse_args()

    mcp = construir(a.port, a.host)
    if a.http:
        mcp.settings.log_level = "WARNING"
        # Em 0.0.0.0 (container) o SDK NAO liga a protecao contra DNS rebinding sozinho.
        # LAB_MCP_HOSTS_PERMITIDOS="localhost:*,127.0.0.1:*" religa a validacao de Host/Origin.
        permitidos = [h.strip() for h in os.environ.get("LAB_MCP_HOSTS_PERMITIDOS", "").split(",") if h.strip()]
        seg = None
        if permitidos:
            seg = TransportSecuritySettings(
                enable_dns_rebinding_protection=True,
                allowed_hosts=permitidos,
                allowed_origins=[f"http://{h}" for h in permitidos],
            )
        mcp.run("streamable-http", host=a.host, port=a.port, transport_security=seg)
    else:
        mcp.run("stdio")


if __name__ == "__main__":
    main()
