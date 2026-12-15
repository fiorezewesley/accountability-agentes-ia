"""E6 - Rastreabilidade minima com blockchain real (Hyperledger Besu, QBFT, 1 validador).

Arquitetura:  MCP (emissor) --ancora/revoga--> Besu <--consulta/registra verificacao-- A2A (verificador)

Perguntas:
  - A ancoragem on-chain acrescenta algo que a assinatura sozinha nao da? (revogacao, trilha)
  - O controle de acesso do contrato barra um agente intruso? A tentativa fica registrada?
  - Quanto custa (tempo, gas, dinheiro) numa rede local com gas gratuito?

Pre-requisito: no Besu em LAB_BESU_URL (padrao http://127.0.0.1:18545). Se nao estiver no ar e o
Docker existir, o experimento sobe `docker-compose.besu.yml` sozinho.
Parametro: LAB_N_ANCORAGENS (padrao 30).
"""

from __future__ import annotations

import asyncio
import copy
import json
import os
import shutil
import subprocess
import time

import httpx
from mcp import Client

from clientes import cliente_a2a
from core import credenciais
from core.rastreabilidade import ARQ_IMPLANTACAO, URL_PADRAO, Rastreabilidade
from experimentos.infra import RAIZ, a2a, mcp_http, resumo_ms, salvar_json

URL = os.environ.get("LAB_BESU_URL", URL_PADRAO)
N = int(os.environ.get("LAB_N_ANCORAGENS", 30))
P_MCP, P_A2A = 18061, 18062


def _rpc(metodo: str, params: list | None = None):
    r = httpx.post(URL, json={"jsonrpc": "2.0", "id": 1, "method": metodo, "params": params or []}, timeout=5).json()
    return r.get("result", r.get("error"))


def _no_no_ar() -> bool:
    try:
        return _rpc("eth_blockNumber") is not None
    except httpx.HTTPError:
        return False


def _subir_besu() -> dict:
    """Sobe o no via docker compose se ainda nao estiver no ar. Retorna como foi."""
    if _no_no_ar():
        return {"como": "ja estava no ar"}
    if not shutil.which("docker"):
        raise RuntimeError("Besu fora do ar e Docker ausente. Suba o no e rode de novo (veja blockchain/README.md).")
    (RAIZ / "blockchain" / "besu" / "rede").mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "LAB_UID": str(os.getuid()), "LAB_GID": str(os.getgid())}
    t0 = time.perf_counter()
    r = subprocess.run(["docker", "compose", "-f", "docker-compose.besu.yml", "up", "-d"], cwd=RAIZ, env=env,
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"docker compose falhou:\n{r.stderr[-1500:]}")
    fim = time.time() + 120
    while time.time() < fim:
        if _no_no_ar() and int(_rpc("eth_blockNumber"), 16) >= 2:
            return {"como": "subido pelo experimento (docker compose)", "segundos_ate_produzir_blocos": round(time.perf_counter() - t0, 1)}
        time.sleep(1)
    raise RuntimeError("Besu nao produziu blocos em 120 s. Veja: docker compose -f docker-compose.besu.yml logs besu")


def _info_no() -> dict:
    n0 = int(_rpc("eth_blockNumber"), 16)
    b0 = _rpc("eth_getBlockByNumber", [hex(n0), False])
    time.sleep(5)
    n1 = int(_rpc("eth_blockNumber"), 16)
    b1 = _rpc("eth_getBlockByNumber", [hex(n1), False])
    dt = int(b1["timestamp"], 16) - int(b0["timestamp"], 16)
    validadores = _rpc("qbft_getValidatorsByBlockNumber", ["latest"])
    return {
        "cliente": _rpc("web3_clientVersion"),
        "chain_id": int(_rpc("eth_chainId"), 16),
        "consenso": "QBFT" if isinstance(validadores, list) else "nao-QBFT (no de teste)",
        "validadores": validadores if isinstance(validadores, list) else None,
        "bloco_atual": n1,
        "segundos_por_bloco_medido": round(dt / max(1, n1 - n0), 2),
        "gas_price_rpc_wei": int(_rpc("eth_gasPrice"), 16),
        "base_fee_wei": int(b1.get("baseFeePerGas", "0x0"), 16),
    }


async def _ciclo_via_protocolos(evidencia: dict) -> dict:
    """Emitir (MCP) -> ancorar (MCP) -> verificar (A2A) -> revogar (MCP) -> verificar de novo (A2A)."""
    passos = {}
    async with Client(f"http://127.0.0.1:{P_MCP}/mcp", cache=None) as mcp:
        nomes = [t.name for t in (await mcp.list_tools()).tools]
        passos["0_tools_mcp"] = nomes
        vc = (await mcp.call_tool("emitir_credencial", {"sujeito": "did:example:aluno-42", "atributo": "curso", "valor": "ADS"})).structured_content
        passos["1_emitida_via_mcp"] = {"id": vc["id"], "emissor": vc["emissor"]}
        passos["2_ancorada_via_mcp"] = (await mcp.call_tool("ancorar_credencial", {"credencial": vc})).structured_content

        cli = await cliente_a2a.abrir(f"http://127.0.0.1:{P_A2A}")
        card = httpx.get(f"http://127.0.0.1:{P_A2A}/.well-known/agent-card.json").json()
        passos["0_skills_a2a"] = [s["id"] for s in card["skills"]]
        passos["3_verificada_via_a2a"], _ = await cliente_a2a.chamar(cli, "verificar_com_rastro", {"credencial": vc})

        passos["4_revogada_via_mcp"] = (await mcp.call_tool("revogar_credencial", {"credencial": vc, "motivo": "matricula cancelada"})).structured_content
        passos["5_verificada_apos_revogacao_via_a2a"], _ = await cliente_a2a.chamar(cli, "verificar_com_rastro", {"credencial": vc})

        adulterada = copy.deepcopy(vc)
        adulterada["sujeito"]["curso"] = "Medicina"
        passos["6_adulterada_via_a2a"], _ = await cliente_a2a.chamar(cli, "verificar_com_rastro", {"credencial": adulterada})

        rastro = (await mcp.call_tool("consultar_rastro", {"credencial": vc})).structured_content
        passos["7_trilha_de_auditoria_via_mcp"] = rastro
        await cli.close()
    evidencia["credencial_do_ciclo"] = vc
    return passos


def _ataques(endereco: str) -> dict:
    em = Rastreabilidade("emissor", url=URL, contrato=endereco)
    intruso = Rastreabilidade("intruso", url=URL, contrato=endereco)
    vc = credenciais.emitir_credencial("did:example:aluno-7", "curso", "ADS")
    em.ancorar(vc)
    return {
        "a_intruso_tenta_revogar_simulacao": intruso.revogar(vc, "sabotagem"),
        "b_intruso_tenta_revogar_tx_enviada": intruso.revogar(vc, "sabotagem", forcar_gas=300_000),
        "c_estado_apos_ataque": em.consultar(vc),
        "d_ancorar_duplicada": em.ancorar(vc),
        "e_evento_em_credencial_inexistente": intruso.registrar_evento(credencial_fantasma(), "VERIFICADA_OK"),
    }


def credencial_fantasma() -> dict:
    return {"id": "urn:uuid:nunca-ancorada", "emissor": "did:key:zFalso", "sujeito": {"id": "x"}}


def _desempenho(endereco: str) -> dict:
    em = Rastreabilidade("emissor", url=URL, contrato=endereco)
    saldo_antes = em.w3.eth.get_balance(em.conta.address)
    bloco_antes = em.w3.eth.block_number
    lat, gas_anc, gas_rev, custo = [], [], [], 0
    for i in range(N):
        vc = credenciais.emitir_credencial(f"did:example:lote-{i}", "curso", "ADS")
        r = em.ancorar(vc)
        lat.append(r["ms_ate_recibo"])
        gas_anc.append(r["gas_usado"])
        custo += r["custo_wei"]
        if i < 5:
            rv = em.revogar(vc, "lote de teste")
            gas_rev.append(rv["gas_usado"])
            custo += rv["custo_wei"]
    saldo_depois = em.w3.eth.get_balance(em.conta.address)
    return {
        "ancoragens": N,
        "latencia_ms_envio_ate_recibo": resumo_ms(lat),
        "gas_ancorar": round(sum(gas_anc) / len(gas_anc)),
        "gas_revogar": round(sum(gas_rev) / len(gas_rev)) if gas_rev else None,
        "custo_total_wei": custo,
        "saldo_emissor_antes_wei": saldo_antes,
        "saldo_emissor_depois_wei": saldo_depois,
        "saldo_inalterado": saldo_antes == saldo_depois,
        "blocos_produzidos_no_periodo": em.w3.eth.block_number - bloco_antes,
        "total_ancoradas_no_contrato": em.contrato.functions.totalAncoradas().call(),
    }


def executar() -> dict:
    res: dict = {"url": URL, "subida": _subir_besu()}
    res["no"] = _info_no()

    em = Rastreabilidade("emissor", url=URL)
    res["implantacao"] = em.implantar()  # contrato novo a cada execucao: execucoes isoladas
    endereco = res["implantacao"]["endereco"]
    env = {"LAB_BESU_URL": URL, "LAB_CONTRATO": endereco}

    evid: dict = {}
    with mcp_http(P_MCP, env=env), a2a(P_A2A, env=env):
        res["ciclo"] = asyncio.run(_ciclo_via_protocolos(evid))
    res["ataques"] = _ataques(endereco)
    res["desempenho"] = _desempenho(endereco)
    res["arquivo_implantacao"] = str(ARQ_IMPLANTACAO.relative_to(RAIZ))
    salvar_json("e6_rastreabilidade.json", res)
    salvar_json("e6_credencial_do_ciclo.json", evid["credencial_do_ciclo"])
    return res


if __name__ == "__main__":
    print(json.dumps(executar(), indent=2, ensure_ascii=False, default=str))
