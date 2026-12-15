"""E5 - Deploy simples: sobe MCP + A2A como no docker-compose e roda um smoke test.

Modo "docker": se o Docker estiver disponivel, faz `docker compose up --build`,
mede o tempo ate os healthchecks, testa e derruba.
Modo "local": sem Docker, sobe os dois servicos em 0.0.0.0 com as MESMAS
variaveis do compose. Force com LAB_DEPLOY=local ou LAB_DEPLOY=docker.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import time
from contextlib import ExitStack

import httpx
from mcp import Client

from clientes import cliente_a2a
from experimentos.infra import RAIZ, a2a, aguardar, mcp_http, salvar_json

ENV_MCP = {"LAB_MCP_HOSTS_PERMITIDOS": "localhost:*,127.0.0.1:*,mcp:*"}
ENV_A2A = {"LAB_A2A_URL_PUBLICA": "http://localhost:18002/"}


def _docker_ok() -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


def _sh(*args: str) -> str:
    r = subprocess.run(list(args), cwd=RAIZ, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(args)}\n{r.stdout}\n{r.stderr}")
    return r.stdout


async def _smoke() -> dict:
    out = {}
    async with Client("http://localhost:18001/mcp", cache=None) as c:
        tools = [t.name for t in (await c.list_tools()).tools]
        vc = (await c.call_tool("emitir_credencial", {"sujeito": "did:example:deploy", "atributo": "ambiente", "valor": "compose"})).structured_content
        out["mcp"] = {"tools": tools, "credencial_emitida": vc["id"], "emissor": vc["emissor"]}
    cli = await cliente_a2a.abrir("http://localhost:18002")  # verifica a assinatura do Agent Card
    r, _ = await cliente_a2a.chamar(cli, "verificar_credencial", {"credencial": vc})
    await cli.close()
    out["a2a"] = {"card_assinatura": "verificada", "verificou_credencial_emitida_pelo_mcp": r}
    out["interoperabilidade"] = "credencial emitida via MCP e verificada via A2A" if r.get("valida") else "FALHOU"
    ataque = httpx.post("http://localhost:18001/mcp", headers={"host": "evil.example:18001", "content-type": "application/json"}, content=b"{}")
    out["dns_rebinding_com_hosts_permitidos"] = {"status": ataque.status_code, "corpo": ataque.text[:60]}
    return out


def _via_docker(res: dict) -> None:
    # Gera as chaves no host antes: o container (usuario sem privilegio) so precisa le-las
    from a2a_agent.agent import _chave_card
    from core import credenciais  # noqa: F401

    _chave_card()
    t0 = time.perf_counter()
    _sh("docker", "compose", "up", "--build", "-d", "--wait")
    res["segundos_ate_saudavel"] = round(time.perf_counter() - t0, 2)
    try:
        res["containers"] = [json.loads(l) for l in _sh("docker", "compose", "ps", "--format", "json").splitlines() if l.strip()]
        res["imagem"] = _sh("docker", "image", "ls", "mcp-a2a-lab:1.0", "--format", "{{.Repository}}:{{.Tag}} {{.Size}}").strip()
        res["smoke"] = asyncio.run(_smoke())
    finally:
        _sh("docker", "compose", "down")


def _local(res: dict) -> None:
    with ExitStack() as pilha:
        t0 = time.perf_counter()
        pilha.enter_context(mcp_http(18001, host="0.0.0.0", env=ENV_MCP))
        pilha.enter_context(a2a(18002, host="0.0.0.0", env=ENV_A2A))
        aguardar("http://localhost:18001/saude")
        aguardar("http://localhost:18002/saude")
        res["segundos_ate_saudavel"] = round(time.perf_counter() - t0, 2)
        res["smoke"] = asyncio.run(_smoke())


def executar() -> dict:
    modo = os.environ.get("LAB_DEPLOY") or ("docker" if _docker_ok() else "local")
    res: dict = {"modo": modo}
    (RAIZ / ".chaves").mkdir(exist_ok=True)
    if modo == "docker":
        try:
            _via_docker(res)
        except RuntimeError as e:
            linhas = [l for l in str(e).splitlines() if "error" in l.lower() or "failed" in l.lower()]
            res = {"modo": "local (docker falhou)", "falha_docker": (linhas[-1] if linhas else str(e))[:300]}
            _local(res)
    else:
        _local(res)
    salvar_json("e5_deploy.json", res)
    return res


if __name__ == "__main__":
    print(json.dumps(executar(), indent=2, ensure_ascii=False))
