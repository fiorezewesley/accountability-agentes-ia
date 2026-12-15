"""Execucao de acoes delegadas atraves dos protocolos (Figura 1 do artigo): agente de A --A2A--> agente de B
--MCP--> ferramenta de C, com o contrato RegistroAccountability como ponto de verificacao e de registro.

  Agente B (servidor A2A, organizacao B): recebe a cadeia D_n..D_1 como JWS compactos (cadeias opacas, R6),
      confere assinaturas e encadeamento, confere a cadeia no contrato, registra a intencao e aciona C via MCP.
  Ferramenta C (servidor MCP, organizacao C): so executa se a intencao estiver no contrato, aberta, destinada a
      C, com a mesma capacidade e cadeia valida; depois registra o resultado.

Configuracao por ambiente: LAB_BESU_URL, LAB_CONTRATO_ACC (endereco do contrato), LAB_SEMENTE_AGENTES.
"""

from __future__ import annotations

import json
import os
import time

from web3 import Web3

from core import delegacao as dl
from core.accountability import Ledger, conta_da_org, id_org


def configurado() -> bool:
    return bool(os.environ.get("LAB_CONTRATO_ACC"))


def hx(b: bytes) -> str:
    return "0x" + b.hex()


def canonico(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def verificar_cadeia(cadeia: list[str]) -> dict:
    """Cadeia da folha para a raiz. Confere assinatura de cada elo, o resumo do pai, a passagem de
    autoridade (emissor de D_i = sujeito de D_{i-1}) e a atenuacao de escopo e vigencia."""
    if not cadeia:
        return {"valida": False, "motivo": "cadeia vazia"}
    pls = []
    for jws in cadeia:
        if not isinstance(jws, str):
            return {"valida": False, "motivo": "credencial nao e um JWS compacto"}
        v = dl.verificar(jws)
        if not v["valida"]:
            return {"valida": False, "motivo": f"credencial nao confere: {v['motivo']}"}
        pls.append(v["payload"])
    for i, p in enumerate(pls):
        pai = cadeia[i + 1] if i + 1 < len(cadeia) else None
        if (p["pai"] or None) != (hx(dl.resumo_jws(pai)) if pai else None):
            return {"valida": False, "motivo": f"elo {i}: resumo do pai nao confere"}
        if pai:
            q = pls[i + 1]
            if p["iss"] != q["sub"]:
                return {"valida": False, "motivo": f"elo {i}: emissor nao e o sujeito do pai"}
            if not set(p["escopo"]) <= set(q["escopo"]) or p["ini"] < q["ini"] or p["fim"] > q["fim"]:
                return {"valida": False, "motivo": f"elo {i}: escopo ou vigencia excede o do pai"}
    return {"valida": True, "motivo": "cadeia confere", "folha": hx(dl.resumo_jws(cadeia[0])), "payload_folha": pls[0]}


def jws_de_objeto(o: dict) -> str:
    """Reconstroi um JWS a partir de um objeto estruturado (como faria quem recebe JSON e nao a cadeia opaca)."""
    return f"{dl._b64u(canonico(o['cabecalho']))}.{dl._b64u(canonico(o['payload']))}.{o['assinatura']}"


def objeto_de_jws(jws: str) -> dict:
    cab, corpo, assin = jws.split(".")
    return {"cabecalho": json.loads(dl._b64u_dec(cab)), "payload": json.loads(dl._b64u_dec(corpo)), "assinatura": assin}


class Participante:
    """Cliente do contrato com a conta de uma organizacao."""

    def __init__(self, org: str, url: str | None = None, endereco: str | None = None):
        self.org = org
        self.l = Ledger(url or os.environ.get("LAB_BESU_URL"), endereco or os.environ["LAB_CONTRATO_ACC"])
        self.conta = conta_da_org(org)

    def cadeia_valida(self, h: str) -> int:
        return self.l.cadeia_valida(bytes.fromhex(h[2:]))

    def intencao(self, nu: str) -> dict:
        d, oex, bloco, cap, est = self.l.f().consultarIntencao(bytes.fromhex(nu[2:])).call()
        return {"delegacao": hx(d), "org_exec": hx(oex), "bloco": bloco, "capacidade": cap, "estado": est}

    def enviar(self, chamada) -> dict:
        return self.l.enviar(self.conta, chamada)


class AgenteB:
    """Logica do agente da organizacao B (a parte sincrona; a chamada MCP fica no servidor A2A)."""

    MOTIVO_CADEIA = {1: "A1: cadeia com elo inexistente", 2: "A2: cadeia revogada", 3: "A2: cadeia fora da vigencia"}

    def __init__(self, org: str = "B"):
        self.p = Participante(org)
        self.agente = dl.Agente.de_semente("agente-b", org, os.environ.get("LAB_SEMENTE_AGENTES", "lab"))

    def preparar(self, args: dict) -> dict:
        """Verifica e registra a intencao. Devolve o que a ferramenta precisa receber, ou a recusa."""
        cadeia = args.get("cadeia")
        if cadeia is None and "cadeia_objetos" in args:
            cadeia = [jws_de_objeto(o) for o in args["cadeia_objetos"]]
        v = verificar_cadeia(cadeia or [])
        if not v["valida"]:
            return {"ok": False, "etapa": "agente_b", "motivo": v["motivo"]}
        pl, cap = v["payload_folha"], args["capacidade"]
        if pl["sub"] != self.agente.did:
            return {"ok": False, "etapa": "agente_b", "motivo": "A4: credencial nao e destinada a este agente"}
        if cap not in pl["escopo"]:
            return {"ok": False, "etapa": "agente_b", "motivo": "A1: capacidade fora do escopo"}
        c = self.p.cadeia_valida(v["folha"])
        if c:
            return {"ok": False, "etapa": "agente_b", "motivo": self.MOTIVO_CADEIA[c]}
        nu, sal = os.urandom(32), os.urandom(16)
        h_req = dl.resumo_com_sal(sal, canonico(args.get("pedido", {})))
        r = self.p.enviar(self.p.l.f().registrarIntencao(nu, bytes.fromhex(v["folha"][2:]), dl.BIT[cap], h_req,
                                                        id_org(args.get("org_exec", "C"))))
        if not r.get("ok"):
            return {"ok": False, "etapa": "contrato", "motivo": r.get("motivo")}
        return {"ok": True, "nu": hx(nu), "sal_req": sal.hex(), "intencao": {k: r[k] for k in ("bloco", "indice", "ms", "gas")},
                "chamada_mcp": {"nu": hx(nu), "cadeia": cadeia, "capacidade": cap, "pedido": args.get("pedido", {})}}


class FerramentaC:
    """Logica da ferramenta da organizacao C, exposta pelo servidor MCP."""

    def __init__(self, org: str = "C"):
        self.p = Participante(org)
        self.id_org = hx(id_org(org))

    def executar(self, nu: str, cadeia: list[str], capacidade: str, pedido: dict) -> dict:
        t0 = time.perf_counter()
        try:
            i = self.p.intencao(nu)
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "motivo": f"consulta falhou: {e}"}
        if i["estado"] != 1:
            return {"ok": False, "motivo": "intencao inexistente ou concluida no contrato"}
        if i["org_exec"] != self.id_org:
            return {"ok": False, "motivo": "A4: intencao destinada a outra organizacao"}
        if i["capacidade"] != dl.BIT.get(capacidade):
            return {"ok": False, "motivo": "A1: capacidade difere da registrada na intencao"}
        v = verificar_cadeia(cadeia)
        if not v["valida"] or v["folha"] != i["delegacao"]:
            return {"ok": False, "motivo": "A3: cadeia apresentada nao confere com a ancorada"}
        if self.p.cadeia_valida(v["folha"]):
            return {"ok": False, "motivo": "A2: cadeia revogada ou fora da vigencia"}
        saida = {"capacidade": capacidade, "pedido": pedido, "protocolo": Web3.keccak(text=nu).hex()[:16]}
        sal = os.urandom(16)
        h_res = dl.resumo_com_sal(sal, canonico(saida))
        ms_verif = round((time.perf_counter() - t0) * 1000, 2)
        r = self.p.enviar(self.p.l.f().registrarResultado(bytes.fromhex(nu[2:]), h_res))
        if not r.get("ok"):
            return {"ok": False, "motivo": r.get("motivo")}
        return {"ok": True, "saida": saida, "sal_res": sal.hex(), "h_res": hx(h_res), "ms_verificacao": ms_verif,
                "resultado": {k: r[k] for k in ("bloco", "indice", "ms", "gas")}}

    def consultar(self, nu: str) -> dict:
        return self.p.intencao(nu)
