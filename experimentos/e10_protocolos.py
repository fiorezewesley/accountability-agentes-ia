"""E10 - Acoes delegadas atraves dos protocolos MCP e A2A (artigo SBRC, Secoes 5 e 6).

Fluxo da Figura 1: o agente de A (este experimento) chama, via A2A, o agente de B, passando a cadeia D_2, D_1
como JWS compactos; o agente de B confere a cadeia (local e no ledger), registra a intencao e chama, via MCP, a
ferramenta de C; a ferramenta confere a intencao no ledger, executa e registra o resultado.

Mede: (1) o fluxo legitimo de ponta a ponta e o tempo acrescentado pelos protocolos; (2) recusas por cada
parte: capacidade fora do escopo e cadeia revogada (agente B), chamada direta a C sem intencao registrada e com
capacidade diferente da registrada (ferramenta C, como faria um agente B desonesto); (3) R6: a mesma cadeia
enviada como objeto estruturado em vez de JWS; (4) a atribuicao das acoes pelo auditor.

Rede: o no em LAB_BESU_URL (padrao 127.0.0.1:18545). Parametro: LAB_N_ACOES (padrao 10).
"""

from __future__ import annotations

import asyncio
import json
import os
import time

from eth_account import Account
from mcp import Client

from clientes import cliente_a2a
from core import delegacao as dl
from core.accountability import CHAVES_TESTE, Auditor, Ledger, conta_da_org, id_org
from core.execucao_delegada import hx, objeto_de_jws
from experimentos.e6_rastreabilidade import URL, _info_no, _subir_besu
from experimentos.infra import a2a, mcp_http, resumo_ms, salvar_json

N = int(os.environ.get("LAB_N_ACOES", 10))
P_MCP, P_A2A = 18081, 18082
SEMENTE = "e10"
ORGS = ["A", "B", "C", "X"]


def _preparar_ledger(evid: dict) -> tuple[Ledger, dict]:
    l = Ledger(URL)
    gov = Account.from_key(CHAVES_TESTE["emissor"])
    evid["implantacao"] = l.implantar(gov)
    for o in ORGS:
        l.enviar(gov, l.f().registrarOrganizacao(id_org(o), conta_da_org(o).address))
    ag = {"principal": dl.Agente.de_semente("principal", "A", SEMENTE),
          "agente-a": dl.Agente.de_semente("agente-a", "A", SEMENTE),
          "agente-b": dl.Agente.de_semente("agente-b", "B", SEMENTE)}
    for a in ag.values():
        r = l.enviar(conta_da_org(a.org), l.f().registrarAgente(a.h))
        assert r["ok"], r
    return l, ag


def _delegar(l: Ledger, em: dl.Agente, suj: dl.Agente, escopo: list[str], pai: str | None, t: int) -> str:
    jws = dl.emitir(em, suj.did, escopo, t - 60, t + 3600, pai)
    r = l.enviar(conta_da_org(em.org), l.f().registrarDelegacao(
        dl.resumo_jws(jws), em.h, suj.h, dl.resumo_jws(pai) if pai else b"\x00" * 32, dl.mascara(escopo), t - 60, t + 3600))
    assert r["ok"], r
    return jws


async def _fluxos(l: Ledger, ag: dict) -> dict:
    out = {"legitimas": [], "recusas": [], "r6": []}
    cli = await cliente_a2a.abrir(f"http://127.0.0.1:{P_A2A}")
    pedir = lambda args: cliente_a2a.chamar(cli, "executar_delegado", args)  # noqa: E731
    e1 = ["emitir_pedido", "consultar_preco", "consultar_estoque"]
    e2 = ["emitir_pedido", "consultar_preco"]

    for i in range(N + 1):  # a acao 0 aquece clientes e conexoes e fica fora das estatisticas
        t = l.w3.eth.get_block("latest")["timestamp"]
        d1 = _delegar(l, ag["principal"], ag["agente-a"], e1, None, t)
        d2 = _delegar(l, ag["agente-a"], ag["agente-b"], e2, d1, t)
        pedido = {"item": f"peca-{i}", "quantidade": i + 1}
        t0 = time.perf_counter()
        r, _ = await pedir({"cadeia": [d2, d1], "capacidade": "emitir_pedido", "pedido": pedido, "org_exec": "C"})
        total = (time.perf_counter() - t0) * 1000
        tx = r["intencao"]["ms"] + r["ferramenta"]["resultado"]["ms"] if r.get("ok") else None
        out["legitimas"].append({"aquecimento": i == 0, "ok": r.get("ok"), "motivo": r.get("motivo"), "nu": r.get("nu"),
                                 "ms_total": round(total, 2),
                                 "ms_transacoes": tx, "ms_protocolos": round(total - tx, 2) if tx else None,
                                 "blocos": [r["intencao"]["bloco"], r["ferramenta"]["resultado"]["bloco"]] if r.get("ok") else None,
                                 "esperado": {"executor": hx(ag["agente-b"].h), "principal": hx(ag["principal"].h),
                                              "cadeia": [hx(dl.resumo_jws(d2)), hx(dl.resumo_jws(d1))],
                                              "capacidade": "emitir_pedido", "org_executora": hx(id_org("C"))},
                                 "documentos": {hx(dl.resumo_jws(d2)): d2, hx(dl.resumo_jws(d1)): d1}})
        print(f"[e10] acao {i}/{N}{' (aquecimento)' if i == 0 else ''}: {'ok' if r.get('ok') else r.get('motivo')}",
              flush=True)

        # --- recusas pelo agente B
        r, _ = await pedir({"cadeia": [d2, d1], "capacidade": "consultar_estoque", "pedido": {}, "org_exec": "C"})
        out["recusas"].append({"rep": i, "ameaca": "A1", "cenario": "capacidade fora de E2, pedida ao agente B",
                               "recusada": not r.get("ok"), "por": r.get("etapa"), "motivo": r.get("motivo")})
        # --- recusas pela ferramenta C, chamada diretamente (agente B desonesto, que pula o registro)
        async with Client(f"http://127.0.0.1:{P_MCP}/mcp", cache=None) as mcp:
            rc = (await mcp.call_tool("executar_acao", {"nu": hx(os.urandom(32)), "cadeia": [d2, d1],
                                                         "capacidade": "emitir_pedido", "pedido": {}})).structured_content
            out["recusas"].append({"rep": i, "ameaca": "A4", "cenario": "chamada direta a C sem intencao registrada",
                                   "recusada": not rc.get("ok"), "por": "ferramenta_c", "motivo": rc.get("motivo")})
            # intencao registrada por B para consultar_preco, mas C e chamada para emitir_pedido
            nu = os.urandom(32)
            rb = l.enviar(conta_da_org("B"), l.f().registrarIntencao(nu, dl.resumo_jws(d2), dl.BIT["consultar_preco"],
                                                                    os.urandom(32), id_org("C")))
            assert rb["ok"], rb
            rc = (await mcp.call_tool("executar_acao", {"nu": hx(nu), "cadeia": [d2, d1], "capacidade": "emitir_pedido",
                                                         "pedido": {}})).structured_content
            out["recusas"].append({"rep": i, "ameaca": "A1", "cenario": "C chamada com capacidade diferente da intencao",
                                   "recusada": not rc.get("ok"), "por": "ferramenta_c", "motivo": rc.get("motivo")})
        # --- R6: a mesma cadeia como objeto estruturado
        r, _ = await pedir({"cadeia_objetos": [objeto_de_jws(d2), objeto_de_jws(d1)], "capacidade": "emitir_pedido",
                            "pedido": {}, "org_exec": "C"})
        out["r6"].append({"rep": i, "aceita": bool(r.get("ok")), "motivo": r.get("motivo")})
        # --- revogacao: A revoga D1; B deve recusar
        rv = l.enviar(conta_da_org("A"), l.f().revogar(dl.resumo_jws(d1)))
        assert rv["ok"], rv
        r, _ = await pedir({"cadeia": [d2, d1], "capacidade": "emitir_pedido", "pedido": {}, "org_exec": "C"})
        out["recusas"].append({"rep": i, "ameaca": "A2", "cenario": "acao pedida apos a revogacao de D1",
                               "recusada": not r.get("ok"), "por": r.get("etapa"), "motivo": r.get("motivo")})
    await cli.close()
    return out


def executar() -> dict:
    evid: dict = {"url": URL, "parametros": {"acoes": N}}
    evid["subida"] = {"como": "consorcio ja no ar"} if os.environ.get("LAB_CONSORCIO") else _subir_besu()
    evid["no"] = _info_no()
    l, ag = _preparar_ledger(evid)
    env = {"LAB_BESU_URL": URL, "LAB_CONTRATO_ACC": evid["implantacao"]["endereco"], "LAB_SEMENTE_AGENTES": SEMENTE,
           "LAB_MCP_URL": f"http://127.0.0.1:{P_MCP}/mcp"}
    t0 = time.perf_counter()
    with mcp_http(P_MCP, env={**env, "LAB_ORG": "C"}), a2a(P_A2A, env={**env, "LAB_ORG": "B"}):
        out = asyncio.run(_fluxos(l, ag))
    evid["duracao_s"] = round(time.perf_counter() - t0, 1)

    todas = [x for x in out["legitimas"] if x["ok"]]
    leg = [x for x in todas if not x["aquecimento"]]
    evid["legitimas"] = {"pedidas": len(out["legitimas"]), "concluidas": len(todas), "medidas": len(leg),
                         "ms_total": resumo_ms([x["ms_total"] for x in leg]) if len(leg) > 1 else None,
                         "ms_transacoes": resumo_ms([x["ms_transacoes"] for x in leg]) if len(leg) > 1 else None,
                         "ms_protocolos": resumo_ms([x["ms_protocolos"] for x in leg]) if len(leg) > 1 else None,
                         "blocos_por_acao": sorted({b[1] - b[0] for b in (x["blocos"] for x in leg)})}
    docs = {h: j for x in out["legitimas"] for h, j in x["documentos"].items()}
    tup = Auditor(l, evid["implantacao"]["bloco"]).reconstruir(docs)
    corretas = 0
    for x in todas:
        t, e = tup.get(x["nu"]), x["esperado"]
        corretas += bool(t) and t.executor == e["executor"] and t.principal == e["principal"] and t.cadeia == e["cadeia"] \
            and t.capacidade == e["capacidade"] and t.org_executora == e["org_executora"] and t.resultado is not None \
            and bool(t.documentos_conferem)
    evid["atribuicao"] = {"acoes": len(todas), "corretas": corretas}
    por = {}
    for rc in out["recusas"]:
        k = rc["cenario"]
        p = por.setdefault(k, {"ameaca": rc["ameaca"], "tentativas": 0, "recusadas": 0, "por": set(), "motivos": set()})
        p["tentativas"] += 1
        p["recusadas"] += rc["recusada"]
        p["por"].add(rc["por"])
        p["motivos"].add(rc["motivo"])
    evid["recusas"] = {k: {**v, "por": sorted(map(str, v["por"])), "motivos": sorted(map(str, v["motivos"]))}
                       for k, v in por.items()}
    evid["r6_objeto_estruturado"] = {"tentativas": len(out["r6"]), "aceitas": sum(x["aceita"] for x in out["r6"]),
                                     "motivos": sorted({str(x["motivo"]) for x in out["r6"]})}
    evid["acoes"] = [{k: v for k, v in x.items() if k != "documentos"} for x in out["legitimas"]]
    salvar_json("e10_protocolos.json", evid)
    return evid


if __name__ == "__main__":
    r = executar()
    print(json.dumps({k: r[k] for k in ("legitimas", "atribuicao", "recusas", "r6_objeto_estruturado")},
                     indent=2, ensure_ascii=False, default=str))
