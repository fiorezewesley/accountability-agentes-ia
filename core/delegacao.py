"""Credenciais de delegacao fora da cadeia (Secao 4 do artigo, equacao 1).

Cada credencial D_i e um JWS compacto (RFC 7515, alg EdDSA) assinado pelo emissor:
    payload = {iss, sub, escopo, ini, fim, pai, jti}
O resumo ancorado no ledger e SHA-256 dos BYTES do JWS compacto, nunca de um objeto
reconvertido por um protocolo intermediario (requisito R7: o A2A converte inteiros em double).

O escopo e uma lista de nomes do vocabulario do consorcio; no ledger vira um mapa de bits.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.credenciais import _b64u, _b64u_dec, _pub_de_did, did_key

# Vocabulario de capacidades do consorcio (posicao = bit no mapa de 256 posicoes).
VOCABULARIO = [
    "consultar_estoque",
    "consultar_preco",
    "emitir_pedido",
    "cancelar_pedido",
    "agendar_entrega",
    "emitir_nota",
    "pagar_fatura",
    "ler_historico",
]
BIT = {nome: i for i, nome in enumerate(VOCABULARIO)}


def mascara(escopo: list[str]) -> int:
    m = 0
    for nome in escopo:
        m |= 1 << BIT[nome]
    return m


def sha256(dados: bytes | str) -> bytes:
    return hashlib.sha256(dados.encode() if isinstance(dados, str) else dados).digest()


def resumo_did(did: str) -> bytes:
    return sha256(did)


def resumo_jws(jws: str) -> bytes:
    """Resumo ancorado: SHA-256 dos bytes ASCII do JWS compacto (cadeia opaca)."""
    return sha256(jws.encode("ascii"))


def resumo_com_sal(sal: bytes, conteudo: bytes | str) -> bytes:
    """h_s(x) = H(s || x): impede ataque de dicionario sobre conteudos previsiveis (R6)."""
    return sha256(sal + (conteudo.encode() if isinstance(conteudo, str) else conteudo))


@dataclass
class Agente:
    """Agente com did:key Ed25519. A semente torna o experimento reprodutivel."""

    nome: str
    org: str
    chave: Ed25519PrivateKey

    @classmethod
    def de_semente(cls, nome: str, org: str, semente: str) -> "Agente":
        return cls(nome, org, Ed25519PrivateKey.from_private_bytes(sha256(f"{semente}:{org}:{nome}")))

    @property
    def did(self) -> str:
        return did_key(self.chave.public_key())

    @property
    def h(self) -> bytes:
        return resumo_did(self.did)


def _seg(obj: dict) -> str:
    return _b64u(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode())


def emitir(emissor: Agente, sujeito_did: str, escopo: list[str], ini: int, fim: int, pai_jws: str | None,
           jti: str | None = None) -> str:
    cabecalho = {"alg": "EdDSA", "typ": "JWT", "kid": emissor.did}
    corpo = {
        "iss": emissor.did,
        "sub": sujeito_did,
        "escopo": sorted(escopo, key=BIT.get),
        "ini": ini,
        "fim": fim,
        "pai": "0x" + resumo_jws(pai_jws).hex() if pai_jws else None,
        "jti": jti or os.urandom(12).hex(),  # torna cada emissao unica
    }
    entrada = f"{_seg(cabecalho)}.{_seg(corpo)}"
    return f"{entrada}.{_b64u(emissor.chave.sign(entrada.encode('ascii')))}"


def ler(jws: str) -> dict:
    """Le o payload sem verificar (uso interno do auditor apos verificar)."""
    return json.loads(_b64u_dec(jws.split(".")[1]))


def verificar(jws: str) -> dict:
    """Verifica a assinatura com a chave do emissor resolvida do did:key do payload."""
    try:
        cab, corpo, assin = jws.split(".")
        payload = json.loads(_b64u_dec(corpo))
        cabecalho = json.loads(_b64u_dec(cab))
        if cabecalho.get("alg") != "EdDSA" or cabecalho.get("kid") != payload.get("iss"):
            return {"valida": False, "motivo": "cabecalho incoerente com o emissor"}
        _pub_de_did(payload["iss"]).verify(_b64u_dec(assin), f"{cab}.{corpo}".encode("ascii"))
        return {"valida": True, "motivo": "assinatura EdDSA confere", "payload": payload}
    except InvalidSignature:
        return {"valida": False, "motivo": "assinatura invalida"}
    except (ValueError, KeyError) as e:
        return {"valida": False, "motivo": f"credencial malformada: {e}"}
