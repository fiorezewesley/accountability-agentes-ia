"""Cliente de rastreabilidade on-chain (Besu QBFT local) para as credenciais do laboratorio.

On-chain vai apenas o SHA-256 da credencial canonicalizada (nada pessoal: LGPD).
Contas usadas (chaves PUBLICAS de teste do genesis de desenvolvimento do Besu; nunca use em rede real):
    emissor     -> servidor MCP (ancora e revoga)
    verificador -> agente A2A (registra eventos de verificacao)
    intruso     -> usada so no experimento de ataque (tenta revogar o que nao emitiu)

Configuracao por ambiente:
    LAB_BESU_URL          (padrao http://127.0.0.1:18545)
    LAB_CONTRATO          endereco do contrato; se ausente, le blockchain/besu/rede/implantacao.json
    LAB_GAS_PRECO_WEI     (padrao 0: rede com gas gratuito)
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

from eth_account import Account
from web3 import Web3
from web3.exceptions import ContractLogicError

from core.credenciais import _canonico

RAIZ = Path(__file__).resolve().parent.parent
ARTEFATO = RAIZ / "blockchain" / "contratos" / "RegistroRastreabilidade.json"
ARQ_IMPLANTACAO = RAIZ / "blockchain" / "besu" / "rede" / "implantacao.json"
URL_PADRAO = "http://127.0.0.1:18545"

CHAVES_TESTE = {
    "emissor": "0x8f2a55949038a9610f50fb23b5883af3b4ecb3c3bb792cbcefbd1542c692be63",
    "verificador": "0xc87509a1c067bbde78beb793e6fa76530b6382a4c0241e5e4a9ec0a0f44dc0d3",
    "intruso": "0xae6ae8e5ccbfb04590405997ee2d52d2b330726137b875053c36d94e974d162f",
}
ESTADOS = {0: "INEXISTENTE", 1: "ATIVA", 2: "REVOGADA"}


def hash_credencial(credencial: dict) -> bytes:
    return hashlib.sha256(_canonico(credencial)).digest()


def hash_did(did: str) -> bytes:
    return hashlib.sha256(did.encode()).digest()


def _motivo_revert(dado: Any) -> str | None:
    """Decodifica Error(string) de um revertReason (hex) devolvido pelo no."""
    if not dado:
        return None
    h = dado if isinstance(dado, str) else Web3.to_hex(dado)
    h = h[2:] if h.startswith("0x") else h
    if h.startswith("08c379a0") and len(h) >= 8 + 128:
        corpo = bytes.fromhex(h[8:])
        tam = int.from_bytes(corpo[32:64], "big")
        return corpo[64:64 + tam].decode("utf-8", "replace")
    return "0x" + h


def _artefato() -> dict:
    return json.loads(ARTEFATO.read_text(encoding="utf-8"))


def configurado() -> bool:
    return bool(os.environ.get("LAB_BESU_URL"))


class Rastreabilidade:
    def __init__(self, papel: str = "emissor", url: str | None = None, contrato: str | None = None):
        self.url = url or os.environ.get("LAB_BESU_URL", URL_PADRAO)
        self.w3 = Web3(Web3.HTTPProvider(self.url, request_kwargs={"timeout": 30}))
        self.conta = Account.from_key(os.environ.get(f"LAB_CHAVE_{papel.upper()}", CHAVES_TESTE[papel]))
        self.papel = papel
        self.preco_gas = int(os.environ.get("LAB_GAS_PRECO_WEI", "0"))
        self._chain_id: int | None = None
        endereco = contrato or os.environ.get("LAB_CONTRATO")
        if not endereco and ARQ_IMPLANTACAO.exists():
            endereco = json.loads(ARQ_IMPLANTACAO.read_text())["endereco"]
        self.contrato = self.w3.eth.contract(address=Web3.to_checksum_address(endereco), abi=_artefato()["abi"]) if endereco else None

    # ------------------------------------------------------------------ infra
    @property
    def chain_id(self) -> int:
        if self._chain_id is None:
            self._chain_id = self.w3.eth.chain_id
        return self._chain_id

    def _enviar(self, chamada, forcar_gas: int | None = None) -> dict:
        """Assina e envia; devolve recibo resumido. Se a simulacao reverter e forcar_gas for dado,
        envia mesmo assim para que a tentativa fique registrada on-chain (status 0)."""
        base = {"from": self.conta.address, "nonce": self.w3.eth.get_transaction_count(self.conta.address, "pending"),
                "gasPrice": self.preco_gas, "chainId": self.chain_id}
        simulacao = None
        try:
            tx = chamada.build_transaction(base)  # inclui eth_estimateGas: reverte aqui se for invalido
        except ContractLogicError as e:
            simulacao = str(e.message if hasattr(e, "message") else e)
            if forcar_gas is None:
                return {"ok": False, "enviada": False, "motivo": simulacao}
            tx = chamada.build_transaction({**base, "gas": forcar_gas})
        assinada = self.conta.sign_transaction(tx)
        t0 = time.perf_counter()
        h = self.w3.eth.send_raw_transaction(assinada.raw_transaction)
        rec = self.w3.eth.wait_for_transaction_receipt(h, timeout=60, poll_latency=0.05)
        ms = (time.perf_counter() - t0) * 1000
        out = {
            "ok": rec["status"] == 1,
            "enviada": True,
            "tx": Web3.to_hex(h),
            "bloco": rec["blockNumber"],
            "gas_usado": rec["gasUsed"],
            "preco_gas_wei": self.preco_gas,
            "custo_wei": rec["gasUsed"] * rec.get("effectiveGasPrice", self.preco_gas),
            "ms_ate_recibo": round(ms, 2),
            "conta": self.conta.address,
        }
        if rec["status"] != 1:
            out["motivo"] = _motivo_revert(rec.get("revertReason")) or simulacao
        return out

    # --------------------------------------------------------------- operacoes
    def implantar(self, salvar: bool = True) -> dict:
        art = _artefato()
        fabrica = self.w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"])
        rec = self._enviar(fabrica.constructor())
        recibo = self.w3.eth.get_transaction_receipt(rec["tx"])
        rec["endereco"] = recibo["contractAddress"]
        rec["bytes_bytecode"] = (len(art["bytecode"]) - 2) // 2
        self.contrato = self.w3.eth.contract(address=recibo["contractAddress"], abi=art["abi"])
        if salvar:
            ARQ_IMPLANTACAO.parent.mkdir(parents=True, exist_ok=True)
            ARQ_IMPLANTACAO.write_text(json.dumps({"endereco": rec["endereco"], "tx": rec["tx"], "bloco": rec["bloco"],
                                                   "url": self.url, "chain_id": self.chain_id}, indent=2))
        return rec

    def ancorar(self, credencial: dict, forcar_gas: int | None = None) -> dict:
        h = hash_credencial(credencial)
        r = self._enviar(self.contrato.functions.ancorar(h, hash_did(credencial.get("emissor", ""))), forcar_gas)
        return {"hash_credencial": "0x" + h.hex(), **r}

    def revogar(self, credencial: dict, motivo: str, forcar_gas: int | None = None) -> dict:
        h = hash_credencial(credencial)
        return {"hash_credencial": "0x" + h.hex(), **self._enviar(self.contrato.functions.revogar(h, motivo), forcar_gas)}

    def registrar_evento(self, credencial: dict, tipo: str) -> dict:
        h = hash_credencial(credencial)
        return {"hash_credencial": "0x" + h.hex(), **self._enviar(self.contrato.functions.registrarEvento(h, tipo))}

    def consultar(self, credencial: dict) -> dict:
        h = hash_credencial(credencial)
        estado, emissor, did, ancorada, revogada = self.contrato.functions.consultar(h).call()
        return {
            "hash_credencial": "0x" + h.hex(),
            "estado": ESTADOS[estado],
            "conta_emissora": emissor if estado else None,
            "did_confere": did == hash_did(credencial.get("emissor", "")) if estado else None,
            "ancorada_em": ancorada or None,
            "revogada_em": revogada or None,
        }

    def trilha(self, credencial: dict) -> list[dict]:
        """Linha do tempo imutavel da credencial, reconstruida dos logs (eventos) da blockchain."""
        h = hash_credencial(credencial)
        filtro = {"hashCredencial": h}
        ev = self.contrato.events
        itens = []
        for nome, e in (("ANCORADA", ev.CredencialAncorada), ("REVOGADA", ev.CredencialRevogada), ("EVENTO", ev.EventoRastreio)):
            for log in e.get_logs(argument_filters=filtro, from_block=0):
                a = log["args"]
                itens.append({
                    "bloco": log["blockNumber"], "indice_log": log["logIndex"], "tx": Web3.to_hex(log["transactionHash"]),
                    "tipo": nome if nome != "EVENTO" else f"EVENTO:{a['tipo']}",
                    "conta": a.get("emissor") or a.get("autor"),
                    "quando": a["quando"],
                    **({"motivo": a["motivo"]} if "motivo" in a else {}),
                })
        return sorted(itens, key=lambda x: (x["bloco"], x["indice_log"]))
