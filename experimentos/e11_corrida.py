"""E11 - Corrida entre revogacao e acao (artigo SBRC, A2 e janela de exposicao).

No E7, nas 15 corridas a acao ficou a frente da revogacao no mesmo bloco, qualquer que fosse a ordem de envio.
Este experimento caracteriza o que decide a ordem e exercita o caso em que a revogacao vence:
  ref        acao enviada primeiro, sem intervalo;
  rev0       revogacao enviada primeiro, sem intervalo (repete o E7);
  rev200     revogacao enviada 200 ms antes da acao;
  prioridade revogacao com preco de gas de 1 wei (as demais usam 0), acao enviada primeiro.
As duas transacoes sao assinadas antes de qualquer envio; a acao leva gas fixo para ser incluida mesmo se reverter.
Mede: mesmo bloco ou nao, ordem final, acao aceita, e se a decisao seguiu a ordem registrada (coerencia).

Rede: o no em LAB_BESU_URL. Parametro: LAB_N_CORRIDAS (padrao 10 por variante).
"""

from __future__ import annotations

import json
import os
import time
from collections import defaultdict

from eth_account import Account
from web3 import Web3

from core import delegacao as dl
from core.accountability import CHAVES_TESTE, Ledger, conta_da_org, id_org
from experimentos.e6_rastreabilidade import URL, _info_no, _subir_besu
from experimentos.infra import salvar_json

N = int(os.environ.get("LAB_N_CORRIDAS", 10))
GAS_ACAO = 400_000
VARIANTES = [
    ("ref", "acao enviada primeiro, sem intervalo", "int", 0.0, 0),
    ("rev0", "revogacao enviada primeiro, sem intervalo", "rev", 0.0, 0),
    ("rev200", "revogacao enviada 200 ms antes da acao", "rev", 0.2, 0),
    ("prioridade", "revogacao com preco de gas 1 wei, acao enviada primeiro", "int", 0.0, 1),
]


def _assinar(l: Ledger, conta, chamada, preco: int, gas: int | None = None) -> bytes:
    base = {"from": conta.address, "gasPrice": preco, "chainId": l.chain_id}
    if gas:
        base["gas"] = gas
    tx = chamada.build_transaction(base)
    tx["nonce"] = l._nonce(conta)
    return conta.sign_transaction(tx).raw_transaction


def executar() -> dict:
    evid: dict = {"url": URL, "parametros": {"corridas_por_variante": N}}
    evid["subida"] = {"como": "ja no ar"} if os.environ.get("LAB_CONSORCIO") else _subir_besu()
    evid["no"] = _info_no()
    l = Ledger(URL)
    gov = Account.from_key(CHAVES_TESTE["emissor"])
    evid["implantacao"] = l.implantar(gov)
    for o in ("A", "B", "C"):
        l.enviar(gov, l.f().registrarOrganizacao(id_org(o), conta_da_org(o).address))
    # saldo para a organizacao A pagar 1 wei por unidade de gas na variante "prioridade"
    tx = {"to": conta_da_org("A").address, "value": Web3.to_wei(1, "ether"), "gas": 21000, "gasPrice": 0,
          "chainId": l.chain_id, "nonce": l._nonce(gov)}
    l.recibo(l.enviar_bruto(gov.sign_transaction(tx).raw_transaction))
    sem = "e11"
    ag = {n: dl.Agente.de_semente(n, o, sem) for n, o in (("principal", "A"), ("agente-a", "A"), ("agente-b", "B"))}
    for a in ag.values():
        assert l.enviar(conta_da_org(a.org), l.f().registrarAgente(a.h))["ok"]

    corridas = []
    for chave, desc, primeiro, intervalo, preco_rev in VARIANTES:
        for k in range(N):
            t = l.w3.eth.get_block("latest")["timestamp"]
            e1, e2 = ["emitir_pedido", "consultar_preco"], ["emitir_pedido"]
            d1 = dl.emitir(ag["principal"], ag["agente-a"].did, e1, t - 60, t + 3600, None)
            d2 = dl.emitir(ag["agente-a"], ag["agente-b"].did, e2, t - 60, t + 3600, d1)
            for jws, em, suj, pai, esc in ((d1, ag["principal"], ag["agente-a"], None, e1),
                                           (d2, ag["agente-a"], ag["agente-b"], d1, e2)):
                r = l.enviar(conta_da_org("A"), l.f().registrarDelegacao(
                    dl.resumo_jws(jws), em.h, suj.h, dl.resumo_jws(pai) if pai else b"\x00" * 32, dl.mascara(esc),
                    t - 60, t + 3600))
                assert r["ok"], r
            nu = os.urandom(32)
            raw_rev = _assinar(l, conta_da_org("A"), l.f().revogar(dl.resumo_jws(d1)), preco_rev)
            raw_int = _assinar(l, conta_da_org("B"), l.f().registrarIntencao(
                nu, dl.resumo_jws(d2), dl.BIT["emitir_pedido"], os.urandom(32), id_org("C")), 0, GAS_ACAO)
            ordem = [("rev", raw_rev), ("int", raw_int)] if primeiro == "rev" else [("int", raw_int), ("rev", raw_rev)]
            hs = {}
            hs[ordem[0][0]] = l.enviar_bruto(ordem[0][1])
            if intervalo:
                time.sleep(intervalo)
            hs[ordem[1][0]] = l.enviar_bruto(ordem[1][1])
            rr, ri = l.recibo(hs["rev"]), l.recibo(hs["int"])
            acao_antes = (ri["bloco"], ri["indice"]) < (rr["bloco"], rr["indice"])
            corridas.append({"variante": chave, "rep": k, "mesmo_bloco": ri["bloco"] == rr["bloco"],
                             "posicao_revogacao": [rr["bloco"], rr["indice"]], "posicao_acao": [ri["bloco"], ri["indice"]],
                             "revogacao_primeiro_no_ledger": not acao_antes, "acao_aceita": ri["ok"],
                             "motivo": ri.get("motivo"), "coerente": ri["ok"] == acao_antes, "revogacao_ok": rr["ok"]})
        print(f"[e11] {chave}: {N} corridas", flush=True)

    res = {}
    for chave, desc, *_ in VARIANTES:
        cs = [c for c in corridas if c["variante"] == chave]
        res[chave] = {"descricao": desc, "corridas": len(cs), "mesmo_bloco": sum(c["mesmo_bloco"] for c in cs),
                      "revogacao_a_frente": sum(c["revogacao_primeiro_no_ledger"] for c in cs),
                      "acao_aceita": sum(c["acao_aceita"] for c in cs), "coerentes": sum(c["coerente"] for c in cs),
                      "motivos_recusa": sorted({c["motivo"] for c in cs if not c["acao_aceita"] and c["motivo"]})}
    evid["variantes"] = res
    evid["corridas"] = corridas
    salvar_json("e11_corrida.json", evid)
    return evid


if __name__ == "__main__":
    print(json.dumps(executar()["variantes"], indent=2, ensure_ascii=False))
