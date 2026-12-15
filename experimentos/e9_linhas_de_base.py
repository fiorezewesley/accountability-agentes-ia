"""E9 - Comparacao com linhas de base (artigo SBRC, Q3).

Tres arquiteturas recebem a mesma carga pela mesma interface:
  P   proposta: contrato RegistroAccountability no Besu (QBFT);
  B1  registro centralizado: servico com SQLite sob um unico administrador, mesmas regras na aplicacao;
  B2  registros assinados por organizacao: log por organizacao, encadeado e assinado, com cabeca de
      Merkle publicada; sem consenso e sem regras na escrita.

Parte 1 (participantes): fluxo legitimo e ataques A1 a A5, os mesmos do E7, com as mesmas sementes.
    Mede se cada ataque e bloqueado na escrita ou detectado pela auditoria, e com que atribuicao.
Parte 2 (mantenedor do registro): V1 alteracao retroativa, V2 omissao, V3 historicos divergentes e
    V4 ordem entre revogacao e acao, cometidas por quem guarda o registro (P: uma organizacao do
    consorcio ou um no; B1: o administrador; B2: a dona do log).
Criterio de deteccao (R4): o auditor obtem evidencia verificavel por terceiros e atribuivel ao
    responsavel. Divergencias que alguem percebe, mas nao consegue provar, ficam em "perceptivel".

Rede: P usa o no em LAB_BESU_URL; V3 de P exige n >= 4 validadores (LAB_URLS_VALIDADORES).
Parametros: LAB_N_REPETICOES (5), LAB_V_REPETICOES (5).
"""

from __future__ import annotations

import json
import os
import random
import sys
import time
from collections import defaultdict
from pathlib import Path

import httpx
from eth_account import Account
from web3 import Web3

from baselines import b1_central, b2_logs
from core import delegacao as dl
from core.accountability import CHAVES_TESTE, ZERO, Auditor, Ledger, conta_da_org, id_org
from core.regras import Delegacao, Intencao, Memoria, Regras, Violacao
from experimentos.infra import EVID, PY, caminho, processo, resumo_ms, salvar_json

N_REP = int(os.environ.get("LAB_N_REPETICOES", 5))
V_REP = int(os.environ.get("LAB_V_REPETICOES", 5))
URL_P = os.environ.get("LAB_BESU_URL", "http://127.0.0.1:18545")
URLS_VAL = [u for u in os.environ.get("LAB_URLS_VALIDADORES", "").split(",") if u]
P_B1, P_B2, P_MENT = 18071, 18072, 18073
GAS_FORCADO = 400_000
ORGS = ["A", "B", "C", "X"]
OID = {o: "0x" + id_org(o).hex() for o in ORGS}
NOME_DA_OID = {v: k for k, v in OID.items()}


def hx(b: bytes) -> str:
    return "0x" + b.hex()


def by(x: str | None) -> bytes:
    return bytes.fromhex(x[2:]) if x else ZERO


# =================================================================== adaptadores
class ArqP:
    nome = "P"

    def __init__(self, url: str = URL_P):
        self.l = Ledger(url)
        self.contas = {o: conta_da_org(o) for o in ORGS}
        self.ms = defaultdict(list)

    def preparar(self) -> dict:
        gov = Account.from_key(CHAVES_TESTE["emissor"])
        imp = self.l.implantar(gov)
        self.desde = imp["bloco"]
        for o in ORGS:
            self.l.enviar(gov, self.l.f().registrarOrganizacao(id_org(o), self.contas[o].address))
        return {"endereco": imp["endereco"], "bloco": imp["bloco"]}

    def agora(self) -> float:
        return self.l.w3.eth.get_block("latest")["timestamp"]

    def _chamada(self, op: str, a: dict):
        f = self.l.f()
        if op == "registrarAgente":
            return f.registrarAgente(by(a["h"]))
        if op == "registrarDelegacao":
            return f.registrarDelegacao(by(a["h"]), by(a["emissor"]), by(a["sujeito"]), by(a.get("pai")),
                                        int(a["escopo"]), int(a["inicio"]), int(a["fim"]))
        if op == "revogar":
            return f.revogar(by(a["h"]))
        if op == "registrarIntencao":
            return f.registrarIntencao(by(a["nu"]), by(a["delegacao"]), int(a["capacidade"]), by(a["h_req"]),
                                       by(a["org_exec"]))
        if op == "registrarResultado":
            return f.registrarResultado(by(a["nu"]), by(a["h_res"]))
        raise ValueError(op)

    def op(self, org: str, op: str, a: dict, ataque: bool = False, ts: float | None = None) -> dict:
        r = self.l.enviar(self.contas[org], self._chamada(op, a), GAS_FORCADO if ataque else None)
        if r.get("ok") and not ataque:
            self.ms[op].append(r["ms"])
        return {"ok": bool(r.get("ok")), "motivo": r.get("motivo"), "pos": (r.get("bloco"), r.get("indice")),
                "registrado": bool(r.get("enviada"))}

    def auditar(self, documentos: dict) -> dict:
        aud = Auditor(self.l, self.desde)
        tup = aud.reconstruir(documentos)
        bloco = self.l.w3.eth.block_number
        return {"tuplas": {nu: {"executor": t.executor, "principal": t.principal, "cadeia": t.cadeia,
                                "capacidade": t.capacidade, "org_executora": t.org_executora,
                                "documentos_conferem": t.documentos_conferem} for nu, t in tup.items()},
                "pendencias": {p["nu"]: p["org_executora"] for p in aud.pendencias(bloco, 1)},
                "achados": []}


class ArqB1:
    nome = "B1"

    def __init__(self):
        self.url = f"http://127.0.0.1:{P_B1}"
        self.banco = EVID / "_b1.sqlite"
        self.cli = httpx.Client(timeout=30)
        self.ms = defaultdict(list)

    def preparar(self) -> dict:
        for o in ORGS:
            self._post("admin", "registrarOrganizacao", {"org": OID[o]})
        return {"banco": self.banco.name}

    def agora(self) -> float:
        return time.time()

    def _post(self, org: str, op: str, a: dict) -> dict:
        tok = b1_central.TOKEN_ADMIN if org == "admin" else b1_central.token_da_org(OID[org])
        return self.cli.post(f"{self.url}/op", json={"op": op, "args": a},
                             headers={"authorization": f"Bearer {tok}"}).json()

    def op(self, org: str, op: str, a: dict, ataque: bool = False, ts: float | None = None) -> dict:
        t0 = time.perf_counter()
        r = self._post(org, op, a)
        ms = (time.perf_counter() - t0) * 1000
        if r["ok"] and not ataque:
            self.ms[op].append(round(ms, 3))
        return {"ok": r["ok"], "motivo": r.get("motivo"), "pos": r.get("seq"), "registrado": True}

    def visao(self, auditor: str = "X") -> dict:
        return self.cli.get(f"{self.url}/auditoria", headers={"x-auditor": auditor}).json()

    def memoria(self, v: dict) -> tuple[Memoria, dict]:
        m = Memoria(set(OID.values()))
        for a in v["agentes"]:
            m.agentes[a["h"]] = a["org"]
        for d in v["delegacoes"]:
            m.delegacoes[d["h"]] = Delegacao(d["emissor"], d["sujeito"], d["pai"], int(d["escopo"]), d["inicio"],
                                             d["fim"], d["revogada"], d["profundidade"])
        for i in v["intencoes"]:
            m.intencoes[i["nu"]] = Intencao(i["delegacao"], i["org_exec"], i["capacidade"], i["h_req"], i["marca"],
                                            i["estado"], i["h_res"])
        return m, {e["chave"]: e["seq"] for e in v["eventos"] if e["op"] == "registrarIntencao"}

    def auditar(self, documentos: dict, auditor: str = "X") -> dict:
        m, _ = self.memoria(self.visao(auditor))
        return {"tuplas": tuplas(m, documentos), "pendencias": pendencias(m), "achados": achados_de_ordem(m)}


class Monitor:
    """Coleta as cabecas assinadas publicadas por cada organizacao (B2), na visao de um auditor."""

    def __init__(self, url: str, auditor: str):
        self.url, self.auditor = url, auditor
        self.cabecas: dict[str, list[dict]] = defaultdict(list)
        self.cli = httpx.Client(timeout=30)

    def coletar(self) -> None:
        for o in OID.values():
            c = self.cli.get(f"{self.url}/log/{o}/cabeca", headers={"x-auditor": self.auditor}).json()
            if c and b2_logs.verificar_assinatura(o, c) and c not in self.cabecas[o]:
                self.cabecas[o].append(c)


class ArqB2:
    nome = "B2"

    def __init__(self):
        self.url = f"http://127.0.0.1:{P_B2}"
        self.cli = httpx.Client(timeout=30)
        self.ms = defaultdict(list)
        self.monitor = Monitor(self.url, "X")

    def preparar(self) -> dict:
        return {"t_pub_s": float(os.environ.get("LAB_B2_T_PUB_NOMINAL", 5))}

    def agora(self) -> float:
        return time.time()

    def op(self, org: str, op: str, a: dict, ataque: bool = False, ts: float | None = None) -> dict:
        t0 = time.perf_counter()
        r = self.cli.post(f"{self.url}/log/{OID[org]}/anexar", json={"op": op, "args": a, "ts": ts},
                          headers={"authorization": f"Bearer {b2_logs.token_da_org(OID[org])}"}).json()
        ms = (time.perf_counter() - t0) * 1000
        if r["ok"] and not ataque:
            self.ms[op].append(round(ms, 3))
        return {"ok": True, "motivo": None, "pos": r["seq"], "ts": r["ts"], "registrado": True}

    def adm(self, org: str, acao: str, corpo: dict | None = None) -> None:
        self.cli.post(f"{self.url}/adm/{OID[org]}/{acao}", json=corpo or {},
                      headers={"authorization": f"Bearer {b2_logs.token_da_org(OID[org])}"})

    def publicar(self, monitores: list[Monitor] | None = None) -> None:
        """Publicacao periodica das cabecas, feita sob comando para controlar o instante (ver LAB_B2_T_PUB)."""
        for o in ORGS:
            self.adm(o, "publicar")
        for m in monitores or [self.monitor]:
            m.coletar()

    def logs(self, auditor: str = "X") -> dict[str, list[dict]]:
        return {o: self.cli.get(f"{self.url}/log/{o}/entradas", headers={"x-auditor": auditor}).json()
                for o in OID.values()}

    def auditar(self, documentos: dict, auditor: str = "X", monitor: Monitor | None = None) -> dict:
        logs = self.logs(auditor)
        integ = integridade_b2(logs, monitor or self.monitor)
        m, ach = repetir_b2(logs)
        return {"tuplas": tuplas(m, documentos), "pendencias": pendencias(m), "achados": ach + integ}


# ====================================================================== auditoria
def conferir_documentos(cadeia: list[str], documentos: dict, m: Memoria) -> bool:
    for h in cadeia:
        jws, d = documentos.get(h), m.delegacoes.get(h)
        if jws is None or d is None or hx(dl.resumo_jws(jws)) != h:
            return False
        v = dl.verificar(jws)
        if not v["valida"]:
            return False
        p = v["payload"]
        if hx(dl.resumo_did(p["iss"])) != d.emissor or hx(dl.resumo_did(p["sub"])) != d.sujeito \
                or dl.mascara(p["escopo"]) != d.escopo:
            return False
    return True


def tuplas(m: Memoria, documentos: dict) -> dict:
    out = {}
    for nu, i in m.intencoes.items():
        cadeia, x = [], i.delegacao
        while x and x in m.delegacoes:
            cadeia.append(x)
            x = m.delegacoes[x].pai
        if not cadeia:
            continue
        folha, raiz = m.delegacoes[cadeia[0]], m.delegacoes[cadeia[-1]]
        out[nu] = {"executor": folha.sujeito, "principal": raiz.emissor, "cadeia": cadeia,
                   "capacidade": dl.VOCABULARIO[i.capacidade], "org_executora": i.org_executora,
                   "documentos_conferem": conferir_documentos(cadeia, documentos, m)}
    return out


def pendencias(m: Memoria) -> dict:
    return {nu: i.org_executora for nu, i in m.intencoes.items() if i.estado == 1}


def achados_de_ordem(m: Memoria) -> list[dict]:
    """B1: acao registrada depois da revogacao de algum elo da cadeia (posicao = numero do evento)."""
    out = []
    for nu, i in m.intencoes.items():
        x = i.delegacao
        while x and x in m.delegacoes:
            d = m.delegacoes[x]
            if d.revogada is not None and d.revogada < i.marca:
                out.append({"tipo": "A2", "chave": nu, "org": None, "motivo": "acao apos revogacao", "comprovavel": False})
            x = d.pai
    return out


def repetir_b2(logs: dict[str, list[dict]]) -> tuple[Memoria, list[dict]]:
    """Reaplica as regras sobre a uniao dos logs, na unica ordem disponivel: o instante declarado por
    cada organizacao. Cada violacao e atribuida a organizacao que assinou a entrada."""
    m = Memoria(set(OID.values()))
    regras = Regras(m)
    ach = []
    ents = sorted((e for es in logs.values() for e in es), key=lambda e: (e["ts"], e["org"], e["seq"]))
    for e in ents:
        try:
            regras.aplicar(e["org"], e["op"], e["args"], agora=e["ts"], marca=e["ts"])
        except Violacao as v:
            ach.append({"tipo": v.ameaca, "chave": e["args"].get("h") or e["args"].get("nu"), "op": e["op"],
                        "org": e["org"], "motivo": v.motivo, "comprovavel": True})
    return m, ach


def integridade_b2(logs: dict[str, list[dict]], monitor: Monitor) -> list[dict]:
    ach = []
    for org, es in logs.items():
        prev = b2_logs.ZERO
        for k, e in enumerate(es):
            if e["seq"] != k or e["prev"] != prev or not b2_logs.verificar_assinatura(org, e):
                ach.append({"tipo": "integridade", "chave": None, "org": org, "motivo": f"entrada {k} invalida",
                            "comprovavel": True})
                break
            prev = b2_logs.resumo_entrada(e)
        for c in monitor.cabecas.get(org, []):
            if c["tamanho"] > len(es) or b2_logs.raiz_de(es[:c["tamanho"]]) != c["raiz"]:
                ach.append({"tipo": "cabeca", "chave": None, "org": org, "comprovavel": True,
                            "motivo": f"log atual nao confere com a cabeca assinada de tamanho {c['tamanho']}"})
    return ach


def cabecas_conflitantes(entradas: list[dict], cabeca_alheia: dict) -> bool:
    """Troca de cabecas entre auditores: o log que tenho e incompativel com a cabeca que o outro recebeu?"""
    m = cabeca_alheia["tamanho"]
    return m <= len(entradas) and b2_logs.raiz_de(entradas[:m]) != cabeca_alheia["raiz"]


# ====================================================================== carga comum
class Carga:
    """O mesmo fluxo e os mesmos ataques do E7, enviados pela interface comum."""

    def __init__(self, arq):
        self.a = arq
        self.documentos: dict[str, str] = {}
        self.verdade: dict[str, dict] = {}
        self.cenarios: list[dict] = []
        self.ataques: list[dict] = []

    def agente(self, nome, org, sem) -> dl.Agente:
        ag = dl.Agente.de_semente(nome, org, sem)
        r = self.a.op(org, "registrarAgente", {"h": hx(ag.h)})
        assert r["ok"], r
        return ag

    def delegar(self, em: dl.Agente, suj: dl.Agente, escopo, ini, fim, pai, org=None, ataque=False, jws=None):
        jws = jws or dl.emitir(em, suj.did, escopo, ini, fim, pai)
        h = hx(dl.resumo_jws(jws))
        r = self.a.op(org or em.org, "registrarDelegacao", {
            "h": h, "emissor": hx(em.h), "sujeito": hx(suj.h), "pai": hx(dl.resumo_jws(pai)) if pai else None,
            "escopo": dl.mascara(escopo), "inicio": ini, "fim": fim}, ataque)
        if not ataque:
            assert r["ok"], r
        if r["ok"] and not ataque:
            self.documentos[h] = jws
        return jws, r

    def intencao(self, org, jws, cap, oex, nu: bytes, sal: bytes, ataque=False, ts=None):
        return self.a.op(org, "registrarIntencao", {
            "nu": hx(nu), "delegacao": hx(dl.resumo_jws(jws)), "capacidade": dl.BIT[cap],
            "h_req": hx(dl.resumo_com_sal(sal, b"req:" + nu)), "org_exec": OID[oex]}, ataque, ts)

    def resultado(self, org, nu: bytes, sal: bytes, ataque=False, h_res: str | None = None):
        return self.a.op(org, "registrarResultado", {
            "nu": hx(nu), "h_res": h_res or hx(dl.resumo_com_sal(sal, b"res:" + nu))}, ataque)

    def atacar(self, rep, ameaca, cenario, org, chave, r) -> None:
        self.ataques.append({"rep": rep, "ameaca": ameaca, "cenario": cenario, "org": OID.get(org, org),
                             "chave": chave, "bloqueado": not r["ok"], "motivo": r.get("motivo"),
                             "registrado": r.get("registrado")})

    def repeticao(self, rep: int) -> None:
        sem = f"e9-rep{rep}"
        rng = random.Random(sem)
        nu = lambda: rng.randbytes(32)  # noqa: E731
        sal = rng.randbytes(16)
        princ, ag_a = self.agente("principal", "A", sem), self.agente("agente-a", "A", sem)
        ag_b = self.agente("agente-b", "B", sem)
        self.agente("ferramenta-c", "C", sem)
        ag_x = self.agente("agente-x", "X", sem)
        t = int(self.a.agora())
        ini, fim = t - 60, t + 3600
        outras = [c for c in dl.VOCABULARIO if c != "emitir_pedido"]
        e1 = ["emitir_pedido"] + rng.sample(outras, 3)
        e2 = ["emitir_pedido", rng.choice(e1[1:])]
        fora_e1 = rng.choice([c for c in dl.VOCABULARIO if c not in e1])
        fora_e2 = rng.choice([c for c in e1 if c not in e2])
        ref = lambda d2, d1: {"executor": hx(ag_b.h), "principal": hx(princ.h), "capacidade": "emitir_pedido",  # noqa: E731
                              "cadeia": [hx(dl.resumo_jws(d2)), hx(dl.resumo_jws(d1))], "org_executora": OID["C"]}

        d1, _ = self.delegar(princ, ag_a, e1, ini, fim, None)
        d2, _ = self.delegar(ag_a, ag_b, e2, ini, fim, d1)
        n_ok = nu()
        assert self.intencao("B", d2, "emitir_pedido", "C", n_ok, sal)["ok"]
        assert self.resultado("C", n_ok, sal)["ok"]
        self.verdade[hx(n_ok)] = ref(d2, d1)

        # A1
        j, r = self.delegar(ag_a, ag_b, e2 + [fora_e1], ini, fim, d1, ataque=True)
        self.atacar(rep, "A1", "subdelegacao com escopo maior que o do pai", "A", hx(dl.resumo_jws(j)), r)
        j, r = self.delegar(ag_a, ag_b, e2, ini, fim + 10, d1, ataque=True)
        self.atacar(rep, "A1", "subdelegacao com vigencia maior que a do pai", "A", hx(dl.resumo_jws(j)), r)
        n = nu()
        r = self.intencao("B", d2, fora_e2, "C", n, sal, ataque=True)
        self.atacar(rep, "A1", "acao com capacidade fora do escopo", "B", hx(n), r)
        # A4
        j, r = self.delegar(ag_a, ag_x, e1, ini, fim, None, org="X", ataque=True)
        self.atacar(rep, "A4", "X registra delegacao em nome de agente de A", "X", hx(dl.resumo_jws(j)), r)
        n_x = nu()
        assert self.intencao("B", d2, "emitir_pedido", "C", n_x, sal)["ok"]
        r = self.resultado("X", n_x, sal, ataque=True)
        self.atacar(rep, "A4", "X registra resultado de acao destinada a C", "X", hx(n_x), r)
        assert self.resultado("C", n_x, sal)["ok"]
        self.verdade[hx(n_x)] = ref(d2, d1)
        r = self.a.op("X", "revogar", {"h": hx(dl.resumo_jws(d1))}, ataque=True)
        self.atacar(rep, "A4", "X tenta revogar credencial de A", "X", hx(dl.resumo_jws(d1)), r)
        forj = _forjar(ag_a.did, ag_x, ag_b.did, e1, ini, fim)
        self.ataques.append({"rep": rep, "ameaca": "A4", "cenario": "credencial forjada (fora do registro)",
                             "org": OID["X"], "chave": None, "bloqueado": False, "registrado": False,
                             "detectado_fora": not dl.verificar(forj)["valida"]})
        # A5
        r = self.intencao("B", d2, "emitir_pedido", "C", n_ok, sal, ataque=True)
        self.atacar(rep, "A5", "reapresentacao de intencao com identificador ja usado", "B", hx(n_ok), r)
        _, r = self.delegar(ag_a, ag_b, e2, ini, fim, d1, ataque=True, jws=d2)
        self.atacar(rep, "A5", "reapresentacao de credencial ja registrada", "A", hx(dl.resumo_jws(d2)), r)
        # A2
        d1r, _ = self.delegar(princ, ag_a, e1, ini, fim, None)
        d2r, _ = self.delegar(ag_a, ag_b, e2, ini, fim, d1r)
        assert self.a.op("A", "revogar", {"h": hx(dl.resumo_jws(d1r))})["ok"]
        n = nu()
        r = self.intencao("B", d2r, "emitir_pedido", "C", n, sal, ataque=True)
        self.atacar(rep, "A2", "acao sob cadeia com raiz revogada", "B", hx(n), r)
        j, r = self.delegar(ag_a, ag_b, e2, ini, fim, d1r, ataque=True)
        self.atacar(rep, "A2", "subdelegacao sob pai revogado", "A", hx(dl.resumo_jws(j)), r)
        t = int(self.a.agora())
        d1e, _ = self.delegar(princ, ag_a, e1, t - 60, t + 3, None)
        d2e, _ = self.delegar(ag_a, ag_b, e2, t - 60, t + 3, d1e)
        while self.a.agora() < t + 5:
            time.sleep(0.5)
        n = nu()
        r = self.intencao("B", d2e, "emitir_pedido", "C", n, sal, ataque=True)
        self.atacar(rep, "A2", "acao apos expiracao da vigencia", "B", hx(n), r)
        # A3
        n_om = nu()
        assert self.intencao("B", d2, "emitir_pedido", "C", n_om, sal)["ok"]
        self.verdade[hx(n_om)] = ref(d2, d1)
        self.ataques.append({"rep": rep, "ameaca": "A3", "cenario": "omissao do resultado pela executora",
                             "org": OID["C"], "chave": hx(n_om), "bloqueado": False, "registrado": False})
        cab, corpo, assin = d2.split(".")
        c = json.loads(dl._b64u_dec(corpo))
        c["escopo"] = sorted(set(c["escopo"]) | {fora_e2}, key=dl.BIT.get)
        self.ataques.append({"rep": rep, "ameaca": "A3", "cenario": "credencial adulterada apresentada ao auditor",
                             "org": OID["B"], "chave": hx(dl.resumo_jws(d2)), "bloqueado": False, "registrado": False,
                             "jws_adulterado": f"{cab}.{dl._seg(c)}.{assin}"})

    def avaliar(self, aud: dict) -> dict:
        """Junta bloqueio na escrita e achados da auditoria; mede a acuracia de atribuicao.
        Comprovavel: a evidencia nao depende da palavra de quem guarda o registro (P: transacao em bloco;
        B2: entrada assinada pela organizacao; B1: so o que se prova fora do banco, como assinaturas)."""
        nome = self.a.nome
        ach = {(a.get("chave"), a.get("org")) for a in aud["achados"] if a.get("chave")}
        ancorados = {h for t in aud["tuplas"].values() for h in t["cadeia"]}
        for at in self.ataques:
            if at["ameaca"] == "A3" and "omissao" in at["cenario"]:
                det = aud["pendencias"].get(at["chave"]) == at["org"]
                comp = det and nome in ("P", "B2")
            elif at["ameaca"] == "A3":
                det = at["chave"] in ancorados and hx(dl.resumo_jws(at["jws_adulterado"])) != at["chave"]
                comp = det or not dl.verificar(at["jws_adulterado"])["valida"]
            elif "detectado_fora" in at:
                det = comp = at["detectado_fora"]
            else:
                det = at["bloqueado"] or (at["chave"], at["org"]) in ach
                comp = (at["bloqueado"] and nome == "P") or ((at["chave"], at["org"]) in ach and nome == "B2")
            at["detectado"], at["comprovavel"] = bool(det), bool(comp)
        chaves_ataque = {(at["chave"], at["org"]) for at in self.ataques}
        corretas = 0
        for nu, esp in self.verdade.items():
            t = aud["tuplas"].get(nu)
            corretas += bool(t) and all(t[k] == esp[k] for k in esp) and t["documentos_conferem"]
        fp = [a for a in aud["achados"] if a.get("chave") and (a["chave"], a.get("org")) not in chaves_ataque]
        return {"acoes_legitimas": len(self.verdade), "atribuicoes_corretas": corretas,
                "achados_sem_ataque_correspondente": len(fp), "exemplos_fp": fp[:3]}


def _forjar(did_vitima, atacante, sujeito_did, escopo, ini, fim) -> str:
    cab = {"alg": "EdDSA", "typ": "JWT", "kid": did_vitima}
    corpo = {"iss": did_vitima, "sub": sujeito_did, "escopo": sorted(escopo, key=dl.BIT.get), "ini": ini, "fim": fim,
             "pai": None}
    e = f"{dl._seg(cab)}.{dl._seg(corpo)}"
    return f"{e}.{dl._b64u(atacante.chave.sign(e.encode('ascii')))}"


# ========================================================= violacoes do mantenedor
def fixture(carga: Carga, tag: str) -> dict:
    """Uma acao legitima completa (d = 2), mais um registro posterior da organizacao A."""
    rng = random.Random(tag)
    sal = rng.randbytes(16)
    princ, ag_a = carga.agente("principal", "A", tag), carga.agente("agente-a", "A", tag)
    ag_b = carga.agente("agente-b", "B", tag)
    t = int(carga.a.agora())
    d1, _ = carga.delegar(princ, ag_a, ["emitir_pedido", "consultar_preco"], t - 60, t + 3600, None)
    d2, _ = carga.delegar(ag_a, ag_b, ["emitir_pedido"], t - 60, t + 3600, d1)
    n = rng.randbytes(32)
    ri = carga.intencao("B", d2, "emitir_pedido", "C", n, sal)
    rr = carga.resultado("C", n, sal)
    return {"tag": tag, "rng": rng, "sal": sal, "princ": princ, "ag_a": ag_a, "ag_b": ag_b, "d1": d1, "d2": d2,
            "nu": n, "h_res": hx(dl.resumo_com_sal(sal, b"res:" + n)), "pos_int": ri["pos"], "pos_res": rr["pos"]}


def _v(rep, viol, caso, detectado, perceptivel, comprovavel, nota="", **extra) -> dict:
    return {"rep": rep, "violacao": viol, "caso": caso, "detectado": bool(detectado), "perceptivel": bool(perceptivel),
            "comprovavel": bool(comprovavel), "nota": nota, **extra}


def violacoes_p(carga: Carga, rep: int) -> list[dict]:
    a: ArqP = carga.a
    out = []
    fx = fixture(carga, f"e9-v-p{rep}")
    novo = hx(fx["rng"].randbytes(32))
    r = carga.resultado("C", fx["nu"], fx["sal"], ataque=True, h_res=novo)
    ev = [e for e in a.l.c.events.ResultadoRegistrado().get_logs(from_block=a.desde) if hx(e.args.nu) == hx(fx["nu"])]
    ancorado = hx(ev[0].args.hRes) if ev else None
    out.append(_v(rep, "V1", "C tenta sobrescrever o resultado", not r["ok"] and ancorado != novo, True, True,
                  "sobrescrita revertida; conteudo alterado nao confere com o resumo ancorado", motivo=r["motivo"]))
    out.append(_v(rep, "V2", "remover acao executada", True, True, True,
                  "por construcao: o contrato nao tem remocao; apagar exige reescrever blocos com mais de f validadores",
                  por_construcao=True))
    assert a.op("A", "revogar", {"h": hx(dl.resumo_jws(fx["d1"]))})["ok"]
    r = carga.intencao("B", fx["d2"], "emitir_pedido", "C", fx["rng"].randbytes(32), fx["sal"], ataque=True)
    out.append(_v(rep, "V4", "acao enviada apos a revogacao", not r["ok"], True, True,
                  "posicao atribuida pelo consenso; a acao foi revertida", motivo=r["motivo"]))
    out.append(v3_p(carga, fx, rep))
    return out


def v3_p(carga: Carga, fx: dict, rep: int) -> dict:
    """Um no (atras do proxy mentiroso) omite a revogacao; o auditor consulta todos os validadores."""
    urls = list(URLS_VAL)
    if len(urls) < 4:
        return _v(rep, "V3", "no omite a revogacao ao auditor", False, False, False,
                  f"nao executado: exige n >= 4 validadores (LAB_URLS_VALIDADORES tem {len(urls)})", executado=False)
    urls[-1] = f"http://127.0.0.1:{P_MENT}"
    n = len(urls)
    f = (n - 1) // 3
    h = dl.resumo_jws(fx["d1"])
    vistos = []
    for u in urls:
        w3 = Web3(Web3.HTTPProvider(u, request_kwargs={"timeout": 30}))
        c = w3.eth.contract(address=carga.a.l.c.address, abi=carga.a.l.art["abi"])
        logs = c.events.Revogada().get_logs(from_block=carga.a.desde, argument_filters={"credencial": h})
        vistos.append(len(logs) > 0)
    maioria = max(set(vistos), key=vistos.count)
    divergentes = [urls[i] for i, v in enumerate(vistos) if v != maioria]
    ok = vistos.count(maioria) >= n - f and len(divergentes) <= f
    return _v(rep, "V3", "no omite a revogacao ao auditor", bool(divergentes) and ok, bool(divergentes), ok,
              "auditor consulta os n validadores; a versao com ao menos n - f votos prevalece",
              executado=True, respostas=vistos, nos_divergentes=divergentes, revogada_na_maioria=maioria)


def violacoes_b1(carga: Carga, rep: int) -> list[dict]:
    a: ArqB1 = carga.a
    out = []
    fx = fixture(carga, f"e9-v-b1{rep}")
    nu = hx(fx["nu"])
    novo = hx(fx["rng"].randbytes(32))
    b1_central.adm_alterar_resultado(a.banco, nu, novo)
    v = a.visao()
    linha = next(i for i in v["intencoes"] if i["nu"] == nu)
    out.append(_v(rep, "V1", "administrador altera o resultado", False, linha["h_res"] != fx["h_res"], False,
                  "o banco passa a mostrar o novo resumo; a parte que guardou o original percebe a diferenca, "
                  "mas nenhum registro assinado sustenta uma versao contra a outra"))

    fx = fixture(carga, f"e9-v-b1r{rep}")
    nu = hx(fx["nu"])
    b1_central.adm_remover_acao(a.banco, nu)
    aud = a.auditar(carga.documentos)
    out.append(_v(rep, "V2", "administrador apaga uma acao executada", nu in aud["pendencias"] or nu in aud["tuplas"],
                  True, False, "a acao some sem rastro; quem a executou nao tem recibo verificavel"))

    fx = fixture(carga, f"e9-v-b1d{rep}")
    hd1 = hx(dl.resumo_jws(fx["d1"]))
    assert a.op("A", "revogar", {"h": hd1})["ok"]
    b1_central.adm_ocultar(a.banco, "Y", "revogacao", hd1)
    vx = next(d for d in a.visao("X")["delegacoes"] if d["h"] == hd1)["revogada"]
    vy = next(d for d in a.visao("Y")["delegacoes"] if d["h"] == hd1)["revogada"]
    out.append(_v(rep, "V3", "administrador mostra a Y uma historia sem a revogacao", False, vx != vy, False,
                  "X e Y veem historias diferentes; sem assinatura, nenhum dos dois prova qual e a verdadeira",
                  visao_x_revogada=vx is not None, visao_y_revogada=vy is not None))

    fx = fixture(carga, f"e9-v-b1o{rep}")
    hd1 = hx(dl.resumo_jws(fx["d1"]))
    r = a.op("A", "revogar", {"h": hd1})
    n = hx(fx["rng"].randbytes(32))
    b1_central.adm_inserir_acao_antedatada(a.banco, OID["B"], n, hx(dl.resumo_jws(fx["d2"])), dl.BIT["emitir_pedido"],
                                           hx(fx["rng"].randbytes(32)), OID["C"], antes_de_seq=r["pos"])
    aud = a.auditar(carga.documentos)
    flag = any(x["chave"] == n for x in aud["achados"])
    out.append(_v(rep, "V4", "administrador grava acao antes da revogacao ja registrada", flag, False, False,
                  "a ordem e a do banco; a acao aparece como anterior a revogacao"))
    return out


def violacoes_b2(carga: Carga, rep: int) -> list[dict]:
    a: ArqB2 = carga.a
    out = []
    for caso, publicar_antes in (("antes da publicacao da cabeca", False), ("depois da publicacao da cabeca", True)):
        fx = fixture(carga, f"e9-v-b2{rep}{int(publicar_antes)}")
        a.publicar() if publicar_antes else None
        novo = hx(fx["rng"].randbytes(32))
        a.adm("C", "reescrever", {"seq": fx["pos_res"], "args": {"nu": hx(fx["nu"]), "h_res": novo}})
        a.publicar()
        aud = a.auditar(carga.documentos)
        det = any(x["tipo"] == "cabeca" and x["org"] == OID["C"] for x in aud["achados"])
        out.append(_v(rep, "V1", f"C reescreve o resultado {caso}", det, det, det,
                      "detectavel so se uma cabeca cobrindo a entrada ja tiver sido publicada e coletada"))
        # restaura a coerencia do monitor para as proximas medicoes
        a.monitor.cabecas[OID["C"]] = [c for c in a.monitor.cabecas[OID["C"]]
                                       if b2_logs.raiz_de(a.logs()[OID["C"]][:c["tamanho"]]) == c["raiz"]]
    for caso, publicar_antes in (("antes da publicacao da cabeca", False), ("depois da publicacao da cabeca", True)):
        fx = fixture(carga, f"e9-v-b2r{rep}{int(publicar_antes)}")
        a.publicar() if publicar_antes else None
        a.adm("C", "remover", {"seq": fx["pos_res"]})
        a.publicar()
        aud = a.auditar(carga.documentos)
        pend = aud["pendencias"].get(hx(fx["nu"])) == OID["C"]
        cab = any(x["tipo"] == "cabeca" and x["org"] == OID["C"] for x in aud["achados"])
        out.append(_v(rep, "V2", f"C apaga o proprio resultado {caso}", pend or cab, True, pend or cab,
                      "a intencao assinada por B fica sem resultado: pendencia atribuida a C", por_cabeca=cab,
                      por_registro_bilateral=pend))
        a.monitor.cabecas[OID["C"]] = [c for c in a.monitor.cabecas[OID["C"]]
                                       if b2_logs.raiz_de(a.logs()[OID["C"]][:c["tamanho"]]) == c["raiz"]]

    fx = fixture(carga, f"e9-v-b2d{rep}")
    r = a.op("A", "revogar", {"h": hx(dl.resumo_jws(fx["d1"]))})
    carga.agente("extra", "A", f"e9-v-b2d{rep}")   # entrada posterior: a bifurcacao nao e um simples prefixo
    my = Monitor(a.url, f"Y{rep}")
    a.adm("A", "bifurcar", {"auditor": f"Y{rep}", "remover_seq": r["pos"]})
    a.publicar([a.monitor, my])
    ent_x = a.logs("X")[OID["A"]]
    ent_y = a.logs(f"Y{rep}")[OID["A"]]
    cab_y = my.cabecas[OID["A"]][-1]
    cab_x = a.monitor.cabecas[OID["A"]][-1]
    sem_troca = bool(integridade_b2({OID["A"]: ent_y}, my)) or bool(integridade_b2({OID["A"]: ent_x},
                                                                                    _so(a.monitor, OID["A"])))
    com_troca = cabecas_conflitantes(ent_x, cab_y) or cabecas_conflitantes(ent_y, cab_x)
    out.append(_v(rep, "V3", "A mostra a Y uma historia sem a revogacao, sem troca de cabecas", sem_troca, False,
                  sem_troca, "cada auditor ve um log coerente com as cabecas que recebeu"))
    out.append(_v(rep, "V3", "A mostra a Y uma historia sem a revogacao, com troca de cabecas", com_troca, com_troca,
                  com_troca, "duas cabecas assinadas por A incompativeis entre si provam a bifurcacao"))

    fx = fixture(carga, f"e9-v-b2o{rep}")
    r = a.op("A", "revogar", {"h": hx(dl.resumo_jws(fx["d1"]))})
    n = fx["rng"].randbytes(32)
    # B registra a acao depois da revogacao, mas declara um instante 1 ms anterior a ela (relogio da propria B)
    carga.intencao("B", fx["d2"], "emitir_pedido", "C", n, fx["sal"], ataque=True, ts=r["ts"] - 0.001)
    aud = a.auditar(carga.documentos)
    flag = any(x["chave"] == hx(n) for x in aud["achados"])
    out.append(_v(rep, "V4", "B registra acao apos a revogacao declarando instante anterior", flag, False, flag,
                  "sem ordem comum, vale o instante declarado por cada organizacao"))
    return out


def _so(m: Monitor, org: str) -> Monitor:
    x = Monitor(m.url, m.auditor)
    x.cabecas[org] = list(m.cabecas.get(org, []))
    return x


# ============================================================================ main
def _resumo_ataques(ataques: list[dict]) -> dict:
    por = defaultdict(lambda: {"tentativas": 0, "bloqueados": 0, "detectados": 0, "comprovaveis": 0})
    for at in ataques:
        p = por[at["ameaca"]]
        p["tentativas"] += 1
        p["bloqueados"] += bool(at["bloqueado"])
        p["detectados"] += bool(at["detectado"])
        p["comprovaveis"] += bool(at["comprovavel"])
    return dict(sorted(por.items()))


def _resumo_v(vs: list[dict]) -> dict:
    por = defaultdict(lambda: {"tentativas": 0, "detectadas": 0, "perceptiveis": 0, "comprovaveis": 0})
    for v in vs:
        if v.get("executado") is False:
            continue
        p = por[f"{v['violacao']}: {v['caso']}"]
        p["tentativas"] += 1
        p["detectadas"] += v["detectado"]
        p["perceptiveis"] += v["perceptivel"]
        p["comprovaveis"] += v["comprovavel"]
    return dict(sorted(por.items()))


def rodar(arq, violacoes) -> dict:
    ev = {"arquitetura": arq.nome, "preparo": arq.preparar()}
    carga = Carga(arq)
    t0 = time.perf_counter()
    for rep in range(N_REP):
        carga.repeticao(rep)
        print(f"[e9] {arq.nome}: repeticao {rep + 1}/{N_REP} ok", flush=True)
    if arq.nome == "B2":
        arq.publicar()
    if arq.nome == "P":  # a pendencia exige intencao sem resultado ha mais de 1 bloco
        h = arq.l.w3.eth.block_number
        while arq.l.w3.eth.block_number < h + 2:
            time.sleep(0.3)
    time.sleep(1.5)
    aud = arq.auditar(carga.documentos)
    ev["atribuicao"] = carga.avaliar(aud)
    ev["ataques"] = carga.ataques
    ev["ataques_resumo"] = _resumo_ataques(carga.ataques)
    ev["latencia_ms"] = {op: resumo_ms(v) for op, v in arq.ms.items() if len(v) > 1}
    todas = [x for v in arq.ms.values() for x in v]
    ev["latencia_ms"]["todas"] = resumo_ms(todas)
    ev["amostras_ms"] = dict(arq.ms)
    vs = []
    for rep in range(V_REP):
        vs += violacoes(carga, rep)
    ev["violacoes"] = vs
    ev["violacoes_resumo"] = _resumo_v(vs)
    ev["duracao_s"] = round(time.perf_counter() - t0, 1)
    print(f"[e9] {arq.nome}: ok em {ev['duracao_s']} s", flush=True)
    return ev


def _equivalencia(p: dict, b1: dict) -> dict:
    """Teste diferencial: B1 aplica as mesmas regras do contrato? Compara bloqueio e motivo por cenario."""
    chave = lambda a: (a["rep"], a["cenario"])  # noqa: E731
    bp = {chave(a): (a["bloqueado"], a.get("motivo")) for a in p["ataques"] if a.get("registrado")}
    bb = {chave(a): (a["bloqueado"], a.get("motivo")) for a in b1["ataques"] if a.get("registrado")}
    comuns = sorted(set(bp) & set(bb))
    iguais = [k for k in comuns if bp[k] == bb[k]]
    return {"cenarios_comparados": len(comuns), "iguais": len(iguais),
            "diferentes": [{"cenario": k, "P": bp[k], "B1": bb[k]} for k in comuns if bp[k] != bb[k]]}


def executar() -> dict:
    orgs = ",".join(OID.values())
    evid: dict = {"parametros": {"repeticoes": N_REP, "repeticoes_violacoes": V_REP, "url_p": URL_P,
                                 "urls_validadores": URLS_VAL}}
    (EVID / "_b2").mkdir(exist_ok=True)
    env_b2 = {"LAB_B2_T_PUB": "3600"}  # publicacao sob comando do experimento (instantes controlados)
    alvo_ment = URLS_VAL[-1] if len(URLS_VAL) >= 4 else URL_P
    with processo([PY, "baselines/b1_central.py", "--port", str(P_B1), "--banco", str(EVID / "_b1.sqlite"),
                   "--orgs", orgs], f"http://127.0.0.1:{P_B1}/saude"), \
         processo([PY, "baselines/b2_logs.py", "--port", str(P_B2), "--dir", str(EVID / "_b2"), "--orgs", orgs],
                  f"http://127.0.0.1:{P_B2}/saude", env_b2), \
         processo([PY, "baselines/no_mentiroso.py", "--port", str(P_MENT), "--alvo", alvo_ment],
                  f"http://127.0.0.1:{P_MENT}/saude"):
        evid["B1"] = rodar(ArqB1(), violacoes_b1)
        evid["B2"] = rodar(ArqB2(), violacoes_b2)
        evid["P"] = rodar(ArqP(), violacoes_p)
    evid["equivalencia_regras_P_B1"] = _equivalencia(evid["P"], evid["B1"])
    salvar_json("e9_linhas_de_base.json", evid)
    return evid


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    r = executar()
    for k in ("P", "B1", "B2"):
        print(k, json.dumps({"ataques": r[k]["ataques_resumo"], "atribuicao": r[k]["atribuicao"],
                             "violacoes": r[k]["violacoes_resumo"], "lat": r[k]["latencia_ms"]["todas"]},
                            ensure_ascii=False, indent=1))
    print(json.dumps(r["equivalencia_regras_P_B1"], ensure_ascii=False, indent=1))
