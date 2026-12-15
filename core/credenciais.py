"""Nucleo de dominio compartilhado entre o servidor MCP e o agente A2A.

A mesma logica e exposta pelos dois protocolos, de modo que as diferencas
medidas no laboratorio reflitam o protocolo, e nao a implementacao.

Tema: um emissor/verificador minimo de credenciais no estilo SSI
(Self-Sovereign Identity). O emissor tem um identificador did:key derivado de
uma chave Ed25519, e as credenciais sao JSON canonicalizado e assinado.
Nao e uma implementacao completa de W3C Verifiable Credentials; e um modelo
didatico, suficiente para exercitar os protocolos com uma carga realista.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

RAIZ = Path(__file__).resolve().parent.parent
DIR_CHAVES = Path(os.environ.get("LAB_DIR_CHAVES", RAIZ / ".chaves"))

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _base58btc(dados: bytes) -> str:
    n = int.from_bytes(dados, "big")
    saida = ""
    while n > 0:
        n, r = divmod(n, 58)
        saida = _B58[r] + saida
    zeros = len(dados) - len(dados.lstrip(b"\x00"))
    return "1" * zeros + saida


def _b64u(dados: bytes) -> str:
    return base64.urlsafe_b64encode(dados).rstrip(b"=").decode()


def _b64u_dec(texto: str) -> bytes:
    return base64.urlsafe_b64decode(texto + "=" * (-len(texto) % 4))


def _canonico(obj: dict) -> bytes:
    """Serializacao deterministica (chaves ordenadas, sem espacos)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def carregar_ou_criar_pem(arq: Path, gerar):
    """Carrega uma chave PEM ou cria de forma atomica (seguro com dois processos iniciando juntos)."""
    import time

    DIR_CHAVES.mkdir(parents=True, exist_ok=True)
    try:
        chave = gerar()
        pem = chave.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        with open(arq, "xb") as f:  # falha se outro processo ja criou
            f.write(pem)
        return chave
    except FileExistsError:
        for _ in range(50):
            dados = arq.read_bytes()
            if dados.strip().endswith(b"-----"):
                return serialization.load_pem_private_key(dados, password=None)
            time.sleep(0.05)
        raise


def _carregar_ou_criar_chave() -> Ed25519PrivateKey:
    return carregar_ou_criar_pem(DIR_CHAVES / "emissor_ed25519.pem", Ed25519PrivateKey.generate)


def did_key(pub: Ed25519PublicKey) -> str:
    """did:key para Ed25519: multicodec 0xed01 + chave publica, em base58btc."""
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "did:key:z" + _base58btc(b"\xed\x01" + raw)


def _pub_de_did(did: str) -> Ed25519PublicKey:
    if not did.startswith("did:key:z"):
        raise ValueError("apenas did:key e suportado")
    alvo = did[len("did:key:z"):]
    n = 0
    for c in alvo:
        n = n * 58 + _B58.index(c)
    dados = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if not dados.startswith(b"\xed\x01"):
        raise ValueError("multicodec nao e Ed25519")
    return Ed25519PublicKey.from_public_bytes(dados[2:])


_CHAVE = _carregar_ou_criar_chave()
DID_EMISSOR = did_key(_CHAVE.public_key())


def emitir_credencial(sujeito: str, atributo: str, valor: str) -> dict:
    """Emite uma credencial assinada (Ed25519) afirmando que `sujeito` possui `atributo`=`valor`."""
    corpo = {
        "id": f"urn:uuid:{uuid.uuid4()}",
        "tipo": ["CredencialVerificavel", "CredencialLab"],
        "emissor": DID_EMISSOR,
        "emitidaEm": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sujeito": {"id": sujeito, atributo: valor},
    }
    assinatura = _CHAVE.sign(_canonico(corpo))
    return {
        **corpo,
        "prova": {
            "tipo": "Ed25519Signature-lab",
            "metodoVerificacao": DID_EMISSOR,
            "valor": _b64u(assinatura),
        },
    }


def verificar_credencial(credencial: dict) -> dict:
    """Verifica a assinatura de uma credencial. Retorna {valida, motivo, emissor}."""
    try:
        prova = credencial["prova"]
        corpo = {k: v for k, v in credencial.items() if k != "prova"}
        pub = _pub_de_did(prova["metodoVerificacao"])
        if prova["metodoVerificacao"] != corpo.get("emissor"):
            return {"valida": False, "motivo": "metodo de verificacao difere do emissor", "emissor": corpo.get("emissor")}
        pub.verify(_b64u_dec(prova["valor"]), _canonico(corpo))
        return {"valida": True, "motivo": "assinatura Ed25519 confere", "emissor": corpo["emissor"]}
    except InvalidSignature:
        return {"valida": False, "motivo": "assinatura invalida (conteudo adulterado?)", "emissor": credencial.get("emissor")}
    except (KeyError, ValueError, TypeError) as e:
        return {"valida": False, "motivo": f"credencial malformada: {e}", "emissor": credencial.get("emissor")}


def hash_sha256(texto: str) -> dict:
    """Calcula o SHA-256 de um texto (util para ancoragem/registro em blockchain)."""
    return {"algoritmo": "sha256", "hex": hashlib.sha256(texto.encode()).hexdigest()}
