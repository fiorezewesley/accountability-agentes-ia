"""E7 - Accountability de acoes delegadas entre organizacoes (artigo SBRC, Secao 7).

Q1 (eficacia): cenarios A1 a A5 com rotulo conhecido, repetidos com sementes distintas.
    Cada ataque on-chain e ENVIADO mesmo quando a simulacao reverte (gas forcado), para que a
    tentativa fique gravada em bloco e seja atribuivel a conta que a fez.
Q2 (custo): gas e tempo ate o recibo por operacao; gas em funcao da profundidade d = 1..5.
Acuracia de atribuicao: o auditor reconstroi a tupla <executor, principal, cadeia, capacidade,
    posicao> so com os eventos do ledger e confere com a verdade de referencia do experimento.

Rede: o no em LAB_BESU_URL (padrao http://127.0.0.1:18545). Sobe docker-compose.besu.yml se preciso.
Parametros: LAB_N_REPETICOES (padrao 5), LAB_PROF_MAXIMA (padrao 5), LAB_REP_GAS (padrao 3).
"""

from __future__ import annotations

import csv
import json
import os
import random
import time
from collections import defaultdict

from eth_account import Account
from web3 import Web3

from core import delegacao as dl
from core.accountability import CHAVES_TESTE, ZERO, Auditor, Ledger, conta_da_org, id_org
from experimentos.e6_rastreabilidade import URL, _info_no, _subir_besu
from experimentos.infra import caminho, resumo_ms, salvar_json

N_REP = int(os.environ.get("LAB_N_REPETICOES", 5))
PROF_MAX = int(os.environ.get("LAB_PROF_MAXIMA", 5))
REP_GAS = int(os.environ.get("LAB_REP_GAS", 3))
GAS_FORCADO = 400_000
SUFIXO = os.environ.get("LAB_SUFIXO_EVID", "")  # ex.: "_n4" quando roda no consorcio
ORGS = ["A", "B", "C", "X"]  # X: organizacao maliciosa, membro do consorcio


class Bancada:
    def __init__(self, ledger: Ledger):
        self.l = ledger
        self.contas = {o: conta_da_org(o) for o in ORGS}
        self.documentos: dict[str, str] = {}   # resumo -> JWS (o que as partes apresentariam ao auditor)
        self.verdade: dict[str, dict] = {}     # nu -> tupla esperada (acoes legitimas)
        self.cenarios: list[dict] = []
        self.amostras = defaultdict(list)      # operacao -> ms
        self.gas = defaultdict(list)
        self.nus_custo: set[str] = set()       # acoes da medicao de custo (fora da verdade de referencia)

    # ------------------------------------------------------------------ apoio
    def tx(self, org: str, chamada, operacao: str, ataque: bool = False) -> dict:
        r = self.l.enviar(self.contas[org], chamada, GAS_FORCADO if ataque else None)
        if r.get("ok") and "ms" in r:
            self.amostras[operacao].append(r["ms"])
            self.gas[operacao].append(r["gas"])
        if not ataque and not r.get("ok"):
            raise RuntimeError(f"operacao legitima falhou ({operacao}): {r.get('motivo')}")
        return r

    def agora(self) -> int:
        return self.l.w3.eth.get_block("latest")["timestamp"]

    def agente(self, nome: str, org: str, semente: str) -> dl.Agente:
        a = dl.Agente.de_semente(nome, org, semente)
        self.tx(org, self.l.f().registrarAgente(a.h), "registrarAgente")
        return a

    def delegar(self, emissor: dl.Agente, sujeito: dl.Agente, escopo: list[str], ini: int, fim: int,
                pai: str | None, org_remetente: str | None = None, ataque: bool = False,
                jws: str | None = None) -> tuple[str, dict]:
        jws = jws or dl.emitir(emissor, sujeito.did, escopo, ini, fim, pai)
        h = dl.resumo_jws(jws)
        hpai = dl.resumo_jws(pai) if pai else ZERO
        r = self.tx(org_remetente or emissor.org,
                    self.l.f().registrarDelegacao(h, emissor.h, sujeito.h, hpai, dl.mascara(escopo), ini, fim),
                    "registrarDelegacao", ataque)
        if r.get("ok"):
            self.documentos["0x" + h.hex()] = jws
        return jws, r

    def intencao(self, sujeito_org: str, jws_folha: str, capacidade: str, org_exec: str, nu: bytes, sal: bytes,
                 ataque: bool = False) -> dict:
        return self.tx(sujeito_org, self.l.f().registrarIntencao(
            nu, dl.resumo_jws(jws_folha), dl.BIT[capacidade], dl.resumo_com_sal(sal, b"req:" + nu), id_org(org_exec)),
            "registrarIntencao", ataque)

    def resultado(self, org: str, nu: bytes, sal: bytes, ataque: bool = False) -> dict:
        return self.tx(org, self.l.f().registrarResultado(nu, dl.resumo_com_sal(sal, b"res:" + nu)),
                       "registrarResultado", ataque)

    def registrar(self, rep: int, ameaca: str, cenario: str, esperado: str, r: dict | None = None,
                  detectado: bool | None = None, extra: dict | None = None) -> None:
        if detectado is None:
            detectado = not r["ok"]
        self.cenarios.append({
            "rep": rep, "ameaca": ameaca, "cenario": cenario, "esperado": esperado, "detectado": detectado,
            "registrado_em_bloco": bool(r and r.get("enviada")),
            "bloco": r.get("bloco") if r else None, "motivo": r.get("motivo") if r else None, **(extra or {})})

    # ------------------------------------------------------------- repeticao
    def repeticao(self, rep: int) -> None:
        sem = f"e7-rep{rep}"
        rng = random.Random(sem)
        nu = lambda: rng.randbytes(32)  # noqa: E731
        sal = rng.randbytes(16)
        princ = self.agente("principal", "A", sem)
        ag_a = self.agente("agente-a", "A", sem)
        ag_b = self.agente("agente-b", "B", sem)
        self.agente("ferramenta-c", "C", sem)
        ag_x = self.agente("agente-x", "X", sem)
        t = self.agora()
        ini, fim = t - 60, t + 3600

        # escopos sorteados: E1 com 4 capacidades (inclui emitir_pedido); E2 = emitir_pedido + 1 de E1
        outras = [c for c in dl.VOCABULARIO if c != "emitir_pedido"]
        e1 = ["emitir_pedido"] + rng.sample(outras, 3)
        e2 = ["emitir_pedido", rng.choice(e1[1:])]
        fora_e1 = rng.choice([c for c in dl.VOCABULARIO if c not in e1])
        fora_e2 = rng.choice([c for c in e1 if c not in e2])

        # --- fluxo legitimo: principal -> A -> B -> ferramenta de C
        d1, _ = self.delegar(princ, ag_a, e1, ini, fim, None)
        d2, _ = self.delegar(ag_a, ag_b, e2, ini, fim, d1)
        n_ok = nu()
        r = self.intencao("B", d2, "emitir_pedido", "C", n_ok, sal)
        self.resultado("C", n_ok, sal)
        self.verdade["0x" + n_ok.hex()] = {
            "executor": "0x" + ag_b.h.hex(), "principal": "0x" + princ.h.hex(), "capacidade": "emitir_pedido",
            "cadeia": ["0x" + dl.resumo_jws(d2).hex(), "0x" + dl.resumo_jws(d1).hex()], "org_executora": "0x" + id_org("C").hex()}
        self.registrar(rep, "benigno", "fluxo legitimo com d=2", "aceita", r, detectado=not r["ok"])

        # --- A1: subdelegacao alem do escopo; acao fora do escopo
        _, r = self.delegar(ag_a, ag_b, e2 + [fora_e1], ini, fim, d1, ataque=True)
        self.registrar(rep, "A1", "subdelegacao com E2 nao contido em E1", "recusa", r)
        _, r = self.delegar(ag_a, ag_b, e2, ini, fim + 10, d1, ataque=True)
        self.registrar(rep, "A1", "subdelegacao com vigencia maior que a do pai", "recusa", r)
        r = self.intencao("B", d2, fora_e2, "C", nu(), sal, ataque=True)
        self.registrar(rep, "A1", "acao com capacidade fora de E_n", "recusa", r)

        # --- A4: personificacao
        _, r = self.delegar(ag_a, ag_x, e1, ini, fim, None, org_remetente="X", ataque=True)
        self.registrar(rep, "A4", "organizacao X registra delegacao em nome de agente de A", "recusa", r)
        n_x = nu()
        self.intencao("B", d2, "emitir_pedido", "C", n_x, sal)
        r = self.resultado("X", n_x, sal, ataque=True)
        self.registrar(rep, "A4", "organizacao X registra resultado de acao destinada a C", "recusa", r)
        self.resultado("C", n_x, sal)
        self.verdade["0x" + n_x.hex()] = {**self.verdade["0x" + n_ok.hex()]}
        r = self.tx("X", self.l.f().revogar(dl.resumo_jws(d1)), "revogar", ataque=True)
        self.registrar(rep, "A4", "organizacao X tenta revogar credencial de A", "recusa", r)
        forjada = _forjar(ag_a.did, ag_x, ag_b.did, e1, ini, fim)
        v = dl.verificar(forjada)
        self.registrar(rep, "A4", "credencial forjada com DID de A e chave de X (fora da cadeia)", "recusa",
                       None, detectado=not v["valida"], extra={"motivo": v["motivo"]})

        # --- A5: reapresentacao
        r = self.intencao("B", d2, "emitir_pedido", "C", n_ok, sal, ataque=True)
        self.registrar(rep, "A5", "reapresentacao de intencao com identificador ja usado", "recusa", r)
        _, r = self.delegar(ag_a, ag_b, e2, ini, fim, d1, ataque=True, jws=d2)
        self.registrar(rep, "A5", "reapresentacao de credencial ja registrada", "recusa", r)

        # --- A2: revogacao em cascata, expiracao e corrida no mesmo bloco
        d1r, _ = self.delegar(princ, ag_a, e1, ini, fim, None)
        d2r, _ = self.delegar(ag_a, ag_b, e2, ini, fim, d1r)
        self.tx("A", self.l.f().revogar(dl.resumo_jws(d1r)), "revogar")
        r = self.intencao("B", d2r, "emitir_pedido", "C", nu(), sal, ataque=True)
        self.registrar(rep, "A2", "acao sob cadeia com raiz revogada (cascata)", "recusa", r)
        _, r = self.delegar(ag_a, ag_b, e2, ini, fim, d1r, ataque=True)
        self.registrar(rep, "A2", "subdelegacao sob pai revogado", "recusa", r)

        t = self.agora()
        d1e, _ = self.delegar(princ, ag_a, e1, t - 60, t + 3, None)
        d2e, _ = self.delegar(ag_a, ag_b, e2, t - 60, t + 3, d1e)
        while time.time() < t + 5:  # relogio de parede: um no de teste so cria bloco quando ha transacao
            time.sleep(0.5)
        r = self.intencao("B", d2e, "emitir_pedido", "C", nu(), sal, ataque=True)
        self.registrar(rep, "A2", "acao apos expiracao da vigencia", "recusa", r)

        self.corrida(rep, princ, ag_a, ag_b, e1, e2, ini, fim, nu(), sal, revogacao_primeiro=rep % 2 == 0)

        # --- A3: omissao do resultado (C nao registra); deteccao feita pelo auditor ao final
        n_om = nu()
        self.intencao("B", d2, "emitir_pedido", "C", n_om, sal)
        self.omissoes = getattr(self, "omissoes", []) + [{"rep": rep, "nu": "0x" + n_om.hex(), "org": "0x" + id_org("C").hex()}]
        self.verdade["0x" + n_om.hex()] = {**self.verdade["0x" + n_ok.hex()]}
        # documento adulterado: escopo de D2 ampliado no payload, assinatura original mantida
        cab, corpo, assin = d2.split(".")
        c = json.loads(dl._b64u_dec(corpo))
        c["escopo"] = sorted(set(c["escopo"]) | {fora_e2}, key=dl.BIT.get)
        self.adulterados = getattr(self, "adulterados", []) + [
            {"rep": rep, "h": "0x" + dl.resumo_jws(d2).hex(), "jws": f"{cab}.{dl._seg(c)}.{assin}"}]

    def corrida(self, rep, princ, ag_a, ag_b, e1, e2, ini, fim, n, sal, revogacao_primeiro: bool) -> None:
        """Revogacao e acao enviadas sem esperar recibo: a ordem no ledger decide, igual para todos."""
        d1c, _ = self.delegar(princ, ag_a, e1, ini, fim, None)
        d2c, _ = self.delegar(ag_a, ag_b, e2, ini, fim, d1c)
        raw_rev, _ = self.l.preparar(self.contas["A"], self.l.f().revogar(dl.resumo_jws(d1c)))
        raw_int, _ = self.l.preparar(self.contas["B"], self.l.f().registrarIntencao(
            n, dl.resumo_jws(d2c), dl.BIT["emitir_pedido"], dl.resumo_com_sal(sal, b"req:" + n), id_org("C")), GAS_FORCADO)
        ordem = [("rev", raw_rev), ("int", raw_int)] if revogacao_primeiro else [("int", raw_int), ("rev", raw_rev)]
        hs = {k: self.l.enviar_bruto(raw) for k, raw in ordem}
        rr, ri = self.l.recibo(hs["rev"]), self.l.recibo(hs["int"])
        acao_antes = (ri["bloco"], ri["indice"]) < (rr["bloco"], rr["indice"])
        coerente = ri["ok"] == acao_antes  # aceita sse ficou antes da revogacao na ordem do ledger
        if ri["ok"]:
            self.resultado("C", n, sal)
            self.verdade["0x" + n.hex()] = {"executor": "0x" + ag_b.h.hex(), "principal": "0x" + princ.h.hex(),
                                            "capacidade": "emitir_pedido", "org_executora": "0x" + id_org("C").hex(),
                                            "cadeia": ["0x" + dl.resumo_jws(d2c).hex(), "0x" + dl.resumo_jws(d1c).hex()]}
        self.registrar(rep, "A2", "corrida entre revogacao e acao", "decisao pela ordem do ledger", ri,
                       detectado=coerente, extra={
                           "enviada_primeiro": ordem[0][0], "mesmo_bloco": ri["bloco"] == rr["bloco"],
                           "posicao_revogacao": [rr["bloco"], rr["indice"]], "posicao_acao": [ri["bloco"], ri["indice"]],
                           "acao_aceita": ri["ok"], "coerente_com_a_ordem": coerente})

    # ------------------------------------------------------------- auditoria
    def auditar(self, desde: int) -> dict:
        aud = Auditor(self.l, desde)
        tuplas = aud.reconstruir(self.documentos)
        corretas = 0
        for nu, esp in self.verdade.items():
            tp = tuplas.get(nu)
            ok = bool(tp) and tp.executor == esp["executor"] and tp.principal == esp["principal"] and \
                tp.capacidade == esp["capacidade"] and tp.cadeia == esp["cadeia"] and tp.org_executora == esp["org_executora"] \
                and tp.documentos_conferem
            corretas += ok
        intrusas = [nu for nu in tuplas if nu not in self.verdade and nu not in self.nus_custo]  # acao registrada que nao deveria existir

        bloco = self.l.w3.eth.block_number
        pend = {p["nu"]: p for p in aud.pendencias(bloco, limite_blocos=1)}
        for o in getattr(self, "omissoes", []):
            achou = pend.get(o["nu"])
            self.registrar(o["rep"], "A3", "omissao do resultado pela organizacao executora", "pendencia atribuida a C",
                           None, detectado=bool(achou and achou["org_executora"] == o["org"]))
        for a in getattr(self, "adulterados", []):
            ok, probl = aud.conferir_documentos([a["h"]], {a["h"]: a["jws"]}, {
                Web3.to_hex(e.args.credencial): e for e in aud._logs("Delegada")})
            self.registrar(a["rep"], "A3", "documento de delegacao adulterado apresentado ao auditor", "recusa",
                           None, detectado=not ok, extra={"motivo": "; ".join(probl)})
        return {"acoes_reconstruidas": len(tuplas), "acoes_legitimas": len(self.verdade),
                "atribuicoes_corretas": corretas, "acuracia_atribuicao": round(corretas / max(1, len(self.verdade)), 4),
                "acoes_registradas_indevidamente": intrusas,
                "exemplo_tupla": vars(next(iter(tuplas.values()))) if tuplas else None}

    # ------------------------------------------------------- custo x profundidade
    def custo_profundidade(self) -> list[dict]:
        linhas = []
        orgs = ["A", "B", "C"]
        for rep in range(REP_GAS):
            for d in range(1, PROF_MAX + 1):
                sem = f"e7-gas-r{rep}-d{d}"
                ags = [self.agente(f"no{k}", orgs[k % 3], sem) for k in range(d + 1)]
                t = self.agora()
                pai = None
                gas_deleg = []
                for k in range(d):
                    pai, r = self.delegar(ags[k], ags[k + 1], ["emitir_pedido", "consultar_preco"], t - 60, t + 3600, pai)
                    gas_deleg.append(r["gas"])
                n_gas = Web3.keccak(text=sem)
                self.nus_custo.add(Web3.to_hex(n_gas))
                r = self.intencao(ags[d].org, pai, "emitir_pedido", "C", n_gas, b"s")
                linhas.append({"rep": rep, "d": d, "gas_intencao": r["gas"], "ms_intencao": r["ms"],
                               "gas_ultima_delegacao": gas_deleg[-1], "gas_delegacoes": gas_deleg})
        return linhas


def _forjar(did_vitima: str, atacante: dl.Agente, sujeito_did: str, escopo, ini, fim) -> str:
    """JWS que declara o DID da vitima como emissor, mas assinado com a chave do atacante."""
    cab = {"alg": "EdDSA", "typ": "JWT", "kid": did_vitima}
    corpo = {"iss": did_vitima, "sub": sujeito_did, "escopo": sorted(escopo, key=dl.BIT.get), "ini": ini, "fim": fim, "pai": None}
    entrada = f"{dl._seg(cab)}.{dl._seg(corpo)}"
    return f"{entrada}.{dl._b64u(atacante.chave.sign(entrada.encode('ascii')))}"


def _taxas(cenarios: list[dict]) -> dict:
    por = defaultdict(lambda: {"tentativas": 0, "detectadas": 0, "registradas_em_bloco": 0})
    for c in cenarios:
        if c["ameaca"] == "benigno":
            continue
        p = por[c["ameaca"]]
        p["tentativas"] += 1
        p["detectadas"] += bool(c["detectado"])
        p["registradas_em_bloco"] += bool(c["registrado_em_bloco"])
    for p in por.values():
        p["taxa_deteccao"] = round(p["detectadas"] / p["tentativas"], 4)
    benignos = [c for c in cenarios if c["ameaca"] == "benigno"]
    return {"por_ameaca": dict(sorted(por.items())),
            "falsos_positivos": sum(c["detectado"] for c in benignos), "execucoes_benignas": len(benignos)}


def _regressao(xs: list[float], ys: list[float]) -> dict:
    n = len(xs)
    mx, my = sum(xs) / n, sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    b = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sxx
    a = my - b * mx
    ss_res = sum((y - (a + b * x)) ** 2 for x, y in zip(xs, ys))
    ss_tot = sum((y - my) ** 2 for y in ys) or 1.0
    return {"intercepto": round(a, 1), "inclinacao_gas_por_nivel": round(b, 1), "r2": round(1 - ss_res / ss_tot, 6)}


def executar() -> dict:
    evid: dict = {"url": URL, "parametros": {"repeticoes": N_REP, "prof_maxima": PROF_MAX, "rep_gas": REP_GAS}}
    evid["subida"] = {"como": "consorcio ja no ar"} if os.environ.get("LAB_CONSORCIO") else _subir_besu()
    evid["no"] = _info_no()
    l = Ledger(URL)
    gov = Account.from_key(CHAVES_TESTE["emissor"])
    evid["implantacao"] = l.implantar(gov)
    desde = evid["implantacao"]["bloco"]
    banc = Bancada(l)
    for o in ORGS:
        banc.l.enviar(gov, l.f().registrarOrganizacao(id_org(o), banc.contas[o].address))

    t0 = time.perf_counter()
    for rep in range(N_REP):
        banc.repeticao(rep)
        print(f"[e7] repeticao {rep + 1}/{N_REP} ok")
    linhas = banc.custo_profundidade()
    # auditoria depois da medicao de custo: as intencoes omitidas ja estao varios blocos no passado
    evid["auditoria"] = banc.auditar(desde)
    evid["q1"] = _taxas(banc.cenarios)
    evid["cenarios"] = banc.cenarios

    evid["q2_gas_profundidade"] = {
        "linhas": linhas,
        "intencao_vs_d": _regressao([x["d"] for x in linhas], [x["gas_intencao"] for x in linhas]),
        "delegacao_vs_d": _regressao([x["d"] for x in linhas], [x["gas_ultima_delegacao"] for x in linhas]),
    }
    with open(caminho(f"e7_gas_profundidade{SUFIXO}.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["rep", "d", "gas_intencao", "ms_intencao", "gas_ultima_delegacao"])
        w.writeheader()
        for x in linhas:
            w.writerow({k: x[k] for k in w.fieldnames})
    evid["q2_tempo_ate_recibo_ms"] = {op: resumo_ms(v) for op, v in banc.amostras.items() if len(v) > 1}
    evid["q2_gas_por_operacao"] = {op: {"min": min(v), "max": max(v), "n": len(v)} for op, v in banc.gas.items()}
    evid["amostras_ms"] = dict(banc.amostras)
    evid["duracao_s"] = round(time.perf_counter() - t0, 1)
    salvar_json(f"e7_accountability{SUFIXO}.json", evid)
    return evid


if __name__ == "__main__":
    r = executar()
    print(json.dumps({k: r[k] for k in ("q1", "auditoria")}, indent=2, ensure_ascii=False, default=str))
    print(json.dumps(r["q2_gas_profundidade"]["intencao_vs_d"], indent=2))
