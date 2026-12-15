"""Roda o laboratorio inteiro e gera as evidencias em ./evidencias.

    python executar_lab.py              # tudo
    python executar_lab.py e3 e4        # so alguns experimentos
    python executar_lab.py e6           # rastreabilidade com Besu (sobe o no via Docker se preciso)
    python executar_lab.py e7           # accountability de acoes delegadas (artigo), no unico
    LAB_N_VALIDADORES=4 python executar_lab.py e8   # consorcio com 4 validadores + tolerancia a falhas
    bash rodar_e9.sh                                # linhas de base B1 e B2 contra o consorcio com 4 validadores
    python executar_lab.py e10                      # acoes delegadas via A2A e MCP com o contrato (no unico)
    python executar_lab.py e11                      # corrida entre revogacao e acao: o que decide a ordem no bloco
    bash rodar_e12.sh                               # carga 1 a 50 acoes/s em P, B1 e B2; RTT 0/50/200 ms em P
    LAB_N=1000 python executar_lab.py e3   # mais amostras de latencia
"""

from __future__ import annotations

import json
import sys
import time

from experimentos import e1_descoberta, e2_trafego, e3_latencia, e4_seguranca, e5_deploy, relatorio
from experimentos.infra import EVID, ambiente, caminho, salvar_json

EXPERIMENTOS = {
    "e1": ("Descoberta de capacidades", e1_descoberta.executar, "e1_resumo.json"),
    "e2": ("Trafego no fio", e2_trafego.executar, None),
    "e3": ("Latencia", e3_latencia.executar, None),
    "e4": ("Seguranca", e4_seguranca.executar, None),
    "e5": ("Deploy", e5_deploy.executar, None),
    "e6": ("Rastreabilidade com Besu", None, None),  # opcional: python executar_lab.py e6
    "e7": ("Accountability de acoes delegadas", None, None),
    "e8": ("Consorcio QBFT e tolerancia a falhas", None, None),
    "e9": ("Linhas de base B1 e B2 (Q3)", None, None),
    "e10": ("Acoes delegadas atraves de MCP e A2A", None, None),
    "e11": ("Corrida entre revogacao e acao", None, None),
    "e12": ("Carga e atraso de rede entre validadores", None, None),
}
LEDGER = {"e6": "e6_rastreabilidade", "e7": "e7_accountability", "e8": "e8_consorcio", "e9": "e9_linhas_de_base", "e10": "e10_protocolos", "e11": "e11_corrida", "e12": "e12_carga"}
PADRAO = ["e1", "e2", "e3", "e4", "e5"]


def main() -> None:
    escolhidos = [a for a in sys.argv[1:] if a in EXPERIMENTOS] or PADRAO
    EVID.mkdir(exist_ok=True)
    caminho("_logs_processos.txt").write_text("")
    if any(c not in LEDGER for c in escolhidos):
        salvar_json("ambiente.json", ambiente())
    for chave in escolhidos:
        nome, fn, arq = EXPERIMENTOS[chave]
        if chave in LEDGER:  # importa web3 so quando necessario
            import importlib

            fn = importlib.import_module(f"experimentos.{LEDGER[chave]}").executar
        print(f"[{chave}] {nome} ...", flush=True)
        t0 = time.perf_counter()
        res = fn()
        if arq:
            salvar_json(arq, res)
        print(f"[{chave}] ok em {time.perf_counter() - t0:.1f}s", flush=True)
    relatorio.executar()
    print(f"\nRelatorio: {EVID / 'RELATORIO.md'}")
    print(json.dumps({"arquivos": sorted(p.name for p in EVID.iterdir())}, ensure_ascii=False))


if __name__ == "__main__":
    main()
