"""Cliente do contrato RegistroAccountability e auditor (Secoes 4 e 5 do artigo).

Cada organizacao tem uma conta Ethereum propria, derivada de forma deterministica do nome
(so para laboratorio; a rede tem gas de preco zero, entao as contas nao precisam de saldo).
A governanca do consorcio e a conta de desenvolvimento do Besu (chave publica de teste).

O auditor reconstroi, so a partir dos eventos do ledger e dos documentos apresentados pelas
partes, a tupla de accountability <executor, principal, cadeia, capacidade, posicao>.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

from eth_account import Account
from web3 import Web3
from web3.exceptions import ContractLogicError
from web3.middleware import ExtraDataToPOAMiddleware

from core import delegacao as dl
from core.rastreabilidade import CHAVES_TESTE, URL_PADRAO, _motivo_revert

RAIZ = Path(__file__).resolve().parent.parent
ARTEFATO = RAIZ / "blockchain" / "contratos" / "RegistroAccountability.json"
ZERO = b"\x00" * 32


def conta_da_org(nome: str):
    return Account.from_key(Web3.keccak(text=f"mcp-a2a-lab:org:{nome}"))


def id_org(nome: str) -> bytes:
    return dl.sha256(f"org:{nome}")


class Ledger:
    def __init__(self, url: str | None = None, endereco: str | None = None):
        self.url = url or os.environ.get("LAB_BESU_URL", URL_PADRAO)
        self.w3 = Web3(Web3.HTTPProvider(self.url, request_kwargs={"timeout": 60}))
        # QBFT grava validadores e assinaturas no extraData (mais de 32 bytes): sem este
        # middleware o web3 recusa os blocos ao ler o timestamp (ExtraDataLengthError).
        self.w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
        self.art = json.loads(ARTEFATO.read_text(encoding="utf-8"))
        self.preco_gas = int(os.environ.get("LAB_GAS_PRECO_WEI", "0"))
        self.chain_id = self.w3.eth.chain_id
        self.c = self.w3.eth.contract(address=endereco, abi=self.art["abi"]) if endereco else None
        self._nonces: dict[str, int] = {}

    # ------------------------------------------------------------------ envio
    def _nonce(self, conta) -> int:
        n = max(self._nonces.get(conta.address, 0), self.w3.eth.get_transaction_count(conta.address, "pending"))
        self._nonces[conta.address] = n + 1
        return n

    def preparar(self, conta, chamada, forcar_gas: int | None = None) -> tuple[bytes | None, str | None]:
        """Assina a transacao. Se a simulacao reverter e forcar_gas for dado, assina mesmo assim
        para a tentativa ficar registrada em bloco (status 0) e ser atribuivel."""
        base = {"from": conta.address, "gasPrice": self.preco_gas, "chainId": self.chain_id}
        simulacao = None
        try:
            tx = chamada.build_transaction(base)
        except ContractLogicError as e:
            simulacao = _limpar(str(getattr(e, "message", e)))
            if forcar_gas is None:
                return None, simulacao
            tx = chamada.build_transaction({**base, "gas": forcar_gas})
        tx["nonce"] = self._nonce(conta)
        return conta.sign_transaction(tx).raw_transaction, simulacao

    def enviar_bruto(self, raw: bytes) -> bytes:
        return self.w3.eth.send_raw_transaction(raw)

    def recibo(self, h: bytes, t0: float | None = None, simulacao: str | None = None) -> dict:
        rec = self.w3.eth.wait_for_transaction_receipt(h, timeout=120, poll_latency=0.05)
        out = {"ok": rec["status"] == 1, "enviada": True, "tx": Web3.to_hex(h), "bloco": rec["blockNumber"],
               "indice": rec["transactionIndex"], "gas": rec["gasUsed"]}
        if t0 is not None:
            out["ms"] = round((time.perf_counter() - t0) * 1000, 2)
        if rec["status"] != 1:
            out["motivo"] = _limpar(_motivo_revert(rec.get("revertReason")) or simulacao or "revertida")
        return out

    def enviar(self, conta, chamada, forcar_gas: int | None = None) -> dict:
        raw, simulacao = self.preparar(conta, chamada, forcar_gas)
        if raw is None:
            return {"ok": False, "enviada": False, "motivo": simulacao}
        t0 = time.perf_counter()
        return self.recibo(self.enviar_bruto(raw), t0, simulacao)

    # ------------------------------------------------------------- operacoes
    def implantar(self, governanca) -> dict:
        fab = self.w3.eth.contract(abi=self.art["abi"], bytecode=self.art["bytecode"])
        r = self.enviar(governanca, fab.constructor())
        r["endereco"] = self.w3.eth.get_transaction_receipt(r["tx"])["contractAddress"]
        r["bytes_bytecode"] = (len(self.art["bytecode"]) - 2) // 2
        self.c = self.w3.eth.contract(address=r["endereco"], abi=self.art["abi"])
        return r

    def f(self):
        return self.c.functions

    def cadeia_valida(self, h: bytes) -> int:
        return self.f().cadeiaValida(h).call()[0]


def _limpar(motivo: str | None) -> str | None:
    if not motivo:
        return motivo
    for prefixo in ("execution reverted: ", "VM Exception while processing transaction: revert ", "revert "):
        motivo = motivo.replace(prefixo, "")
    return motivo


# ====================================================================== auditor
@dataclass
class Tupla:
    nu: str
    executor: str            # resumo do DID do sujeito da folha
    principal: str           # resumo do DID do emissor da raiz
    cadeia: list[str]        # resumos das credenciais, da folha para a raiz
    capacidade: str
    posicao: tuple[int, int]  # (bloco, indice da transacao)
    org_executora: str
    resultado: tuple[int, int] | None = None
    documentos_conferem: bool | None = None
    problemas: list[str] = field(default_factory=list)


class Auditor:
    """Reconstroi as acoes a partir dos eventos e confere os documentos apresentados."""

    def __init__(self, ledger: Ledger, desde_bloco: int = 0):
        self.l = ledger
        self.desde = desde_bloco

    def _logs(self, evento: str) -> list:
        return list(getattr(self.l.c.events, evento)().get_logs(from_block=self.desde))

    def reconstruir(self, documentos: dict[str, str] | None = None) -> dict[str, Tupla]:
        """documentos: resumo hex -> JWS apresentado pelas partes (opcional)."""
        deleg = {Web3.to_hex(e.args.credencial): e for e in self._logs("Delegada")}
        res = {Web3.to_hex(e.args.nu): e for e in self._logs("ResultadoRegistrado")}
        tuplas = {}
        for e in self._logs("IntencaoRegistrada"):
            nu = Web3.to_hex(e.args.nu)
            cadeia, x = [], Web3.to_hex(e.args.delegacao)
            while x != Web3.to_hex(ZERO) and x in deleg:
                cadeia.append(x)
                x = Web3.to_hex(deleg[x].args.pai)
            folha, raiz = deleg[cadeia[0]].args, deleg[cadeia[-1]].args
            r = res.get(nu)
            t = Tupla(nu=nu, executor=Web3.to_hex(folha.sujeito), principal=Web3.to_hex(raiz.emissor), cadeia=cadeia,
                      capacidade=dl.VOCABULARIO[e.args.capacidade], posicao=(e.blockNumber, e.transactionIndex),
                      org_executora=Web3.to_hex(e.args.orgExecutora),
                      resultado=(r.blockNumber, r.transactionIndex) if r else None)
            if documentos is not None:
                t.documentos_conferem, t.problemas = self.conferir_documentos(cadeia, documentos, deleg)
            tuplas[nu] = t
        return tuplas

    @staticmethod
    def conferir_documentos(cadeia: list[str], documentos: dict[str, str], deleg: dict) -> tuple[bool, list[str]]:
        """Cada JWS apresentado precisa: (a) ter resumo igual ao ancorado, (b) assinatura valida,
        (c) emissor/sujeito/pai coerentes com o registrado no ledger."""
        problemas = []
        for h in cadeia:
            jws = documentos.get(h)
            if jws is None:
                problemas.append(f"{h[:10]}: documento nao apresentado")
                continue
            if "0x" + dl.resumo_jws(jws).hex() != h:
                problemas.append(f"{h[:10]}: documento difere do resumo ancorado")
                continue
            v = dl.verificar(jws)
            if not v["valida"]:
                problemas.append(f"{h[:10]}: {v['motivo']}")
                continue
            p, a = v["payload"], deleg[h].args
            if dl.resumo_did(p["iss"]) != a.emissor or dl.resumo_did(p["sub"]) != a.sujeito:
                problemas.append(f"{h[:10]}: emissor ou sujeito diferem do ledger")
            if dl.mascara(p["escopo"]) != a.escopo:
                problemas.append(f"{h[:10]}: escopo difere do ledger")
        return not problemas, problemas

    def pendencias(self, bloco_atual: int, limite_blocos: int) -> list[dict]:
        """Intencoes sem resultado ha mais de `limite_blocos`: omissao atribuivel a organizacao executora."""
        res = {Web3.to_hex(e.args.nu) for e in self._logs("ResultadoRegistrado")}
        return [{"nu": Web3.to_hex(e.args.nu), "org_executora": Web3.to_hex(e.args.orgExecutora),
                 "bloco_intencao": e.blockNumber, "blocos_em_aberto": bloco_atual - e.blockNumber}
                for e in self._logs("IntencaoRegistrada")
                if Web3.to_hex(e.args.nu) not in res and bloco_atual - e.blockNumber > limite_blocos]


__all__ = ["Ledger", "Auditor", "Tupla", "conta_da_org", "id_org", "CHAVES_TESTE", "ZERO"]
