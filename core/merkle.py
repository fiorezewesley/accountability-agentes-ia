"""Arvore de Merkle no formato do RFC 6962/9162 (Certificate Transparency), usada pela linha de base B2.

Folha: H(0x00 || dado). No interno: H(0x01 || esquerda || direita). A divisao usa a maior potencia de 2
menor que n, de modo que a raiz de um prefixo de tamanho m e determinada so pelas m primeiras folhas:
quem guardou a cabeca assinada (m, raiz) detecta qualquer alteracao posterior desse prefixo.
"""

from __future__ import annotations

import hashlib


def _h(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def folha(dado: bytes) -> bytes:
    return _h(b"\x00" + dado)


def raiz(folhas: list[bytes]) -> bytes:
    """Raiz sobre resumos de folha ja calculados (folha(dado))."""
    n = len(folhas)
    if n == 0:
        return _h(b"")
    if n == 1:
        return folhas[0]
    k = 1
    while k * 2 < n:
        k *= 2
    return _h(b"\x01" + raiz(folhas[:k]) + raiz(folhas[k:]))
