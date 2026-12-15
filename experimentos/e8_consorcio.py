"""E8 - Consorcio QBFT com n validadores (artigo SBRC, fatores n e A6).

1. Sobe o consorcio (docker-compose.besu-consorcio.yml) com n = LAB_N_VALIDADORES (4 ou 7).
2. Roda o E7 completo contra ele (Q1 e Q2 com n validadores): evidencias/e7_accountability_n{n}.json.
3. Tolerancia a falhas por parada (A6, parte de disponibilidade): derruba f validadores e confere
   que a rede continua produzindo blocos e aceitando acoes; derruba f + 1 e confere que ela para
   (perde vivacidade, sem bifurcar); religa e confere que volta.
   Faltas bizantinas (reordenar ou omitir de forma ativa) nao sao emuladas aqui: ver o artigo.

Uso:  LAB_N_VALIDADORES=4 python executar_lab.py e8
"""

from __future__ import annotations

import os
import subprocess
import time

import httpx

from experimentos.infra import RAIZ, salvar_json

N = int(os.environ.get("LAB_N_VALIDADORES", 4))
URL = "http://127.0.0.1:18545"
COMPOSE = ["docker", "compose", "-f", "docker-compose.besu-consorcio.yml"] + (["--profile", "n7"] if N > 4 else [])
JANELA_S = int(os.environ.get("LAB_JANELA_S", 15))


def _env() -> dict:
    return {**os.environ, "LAB_N_VALIDADORES": str(N), "LAB_UID": str(os.getuid()), "LAB_GID": str(os.getgid())}


def _dc(*args: str, checar: bool = True) -> str:
    r = subprocess.run(COMPOSE + list(args), cwd=RAIZ, env=_env(), capture_output=True, text=True)
    if checar and r.returncode != 0:
        raise RuntimeError(f"docker compose {' '.join(args)} falhou:\n{r.stderr[-1500:]}")
    return r.stdout


def _rpc(metodo: str, params: list | None = None, url: str = URL):
    r = httpx.post(url, json={"jsonrpc": "2.0", "id": 1, "method": metodo, "params": params or []}, timeout=5).json()
    return r.get("result", r.get("error"))


def _altura() -> int:
    return int(_rpc("eth_blockNumber"), 16)


def _subir() -> dict:
    (RAIZ / "blockchain" / "besu" / f"consorcio-n{N}").mkdir(parents=True, exist_ok=True)
    t0 = time.perf_counter()
    _dc("up", "-d")
    fim = time.time() + 240
    while time.time() < fim:
        try:
            vals = _rpc("qbft_getValidatorsByBlockNumber", ["latest"])
            if isinstance(vals, list) and len(vals) == N and _altura() >= 3:
                return {"validadores": vals, "pares_do_no1": int(_rpc("net_peerCount"), 16),
                        "segundos_ate_produzir_blocos": round(time.perf_counter() - t0, 1)}
        except httpx.HTTPError:
            pass
        time.sleep(2)
    raise RuntimeError("consorcio nao produziu blocos em 240 s. Veja: docker compose -f docker-compose.besu-consorcio.yml logs")


def _blocos_na_janela() -> dict:
    h0 = _altura()
    time.sleep(JANELA_S)
    h1 = _altura()
    return {"altura_inicio": h0, "altura_fim": h1, "blocos": h1 - h0, "janela_s": JANELA_S}


def _acao_aceita() -> dict:
    """Um fluxo minimo (agente, delegacao, intencao) para mostrar que o ledger segue aceitando acoes."""
    from core import delegacao as dl
    from core.accountability import Ledger, id_org
    from experimentos.e7_accountability import Bancada

    import json
    endereco = json.loads((RAIZ / "evidencias" / f"e7_accountability_n{N}.json").read_text())["implantacao"]["endereco"]
    banc = Bancada(Ledger(URL, endereco))
    sem = f"e8-{time.time()}"
    a, b = banc.agente("a", "A", sem), banc.agente("b", "B", sem)
    t = banc.agora()
    d, _ = banc.delegar(a, b, ["emitir_pedido"], t - 60, t + 3600, None)
    r = banc.intencao("B", d, "emitir_pedido", "C", dl.sha256(sem), b"s")
    return {"ok": r["ok"], "ms_ate_recibo": r.get("ms"), "bloco": r.get("bloco"), "org_c": "0x" + id_org("C").hex()[:10]}


def _retomada(h0: int, limite_s: int = 300) -> dict:
    """Tempo ate a rede religada voltar a produzir blocos. Depois de uma parada, o QBFT dobra o
    tempo limite a cada rodada sem quorum (4 s, 8 s, 16 s...), entao a retomada nao e imediata."""
    t0 = time.perf_counter()
    while time.perf_counter() - t0 < limite_s:
        try:
            if _altura() > h0:
                return {"retomou": True, "segundos_ate_retomar": round(time.perf_counter() - t0, 1)}
        except httpx.HTTPError:
            pass
        time.sleep(0.5)
    return {"retomou": False, "segundos_ate_retomar": None, "limite_s": limite_s}


def _mesma_cadeia() -> dict:
    """Ausencia de bifurcacao: todos os validadores devolvem o mesmo hash para a mesma altura."""
    url = lambda i: f"http://127.0.0.1:{18544 + i}"  # noqa: E731  besu1 -> 18545 ... besu7 -> 18551
    alturas = {i: int(_rpc("eth_blockNumber", url=url(i)), 16) for i in range(1, N + 1)}
    h = min(alturas.values())
    hashes = {f"besu{i}": _rpc("eth_getBlockByNumber", [hex(h), False], url=url(i))["hash"] for i in range(1, N + 1)}
    return {"altura_comparada": h, "hashes_distintos": len(set(hashes.values())), "mesma_cadeia": len(set(hashes.values())) == 1,
            "hashes": hashes}


def _tolerancia() -> dict:
    f = (N - 1) // 3
    alvos = [f"besu{i}" for i in range(N, 1, -1)]  # nunca derruba o besu1 (porta RPC usada aqui)
    out = {"n": N, "f": f, "normal": _blocos_na_janela()}
    _dc("stop", *alvos[:f])
    out["com_f_parados"] = {"parados": alvos[:f], **_blocos_na_janela(), "acao": _acao_aceita()}
    _dc("stop", alvos[f])
    out["com_f_mais_1_parados"] = {"parados": alvos[:f + 1], **_blocos_na_janela()}
    h_parada = _altura()
    _dc("start", *alvos[:f + 1])
    out["retomada"] = _retomada(h_parada)
    out["religados"] = _blocos_na_janela()
    time.sleep(3)  # deixa os religados alcancarem a ponta antes de comparar
    out["sem_bifurcacao"] = _mesma_cadeia()
    return out


def executar() -> dict:
    evid = {"n_validadores": N, "subida": _subir()}
    os.environ.update({"LAB_BESU_URL": URL, "LAB_CONSORCIO": "1", "LAB_SUFIXO_EVID": f"_n{N}"})
    from experimentos import e7_accountability
    e7_accountability.SUFIXO = f"_n{N}"
    e7 = e7_accountability.executar()
    evid["e7_resumo"] = {"q1": e7["q1"], "acuracia_atribuicao": e7["auditoria"]["acuracia_atribuicao"],
                         "tempo_ate_recibo_ms": e7["q2_tempo_ate_recibo_ms"],
                         "segundos_por_bloco": e7["no"]["segundos_por_bloco_medido"]}
    evid["tolerancia"] = _tolerancia()
    salvar_json(f"e8_consorcio_n{N}.json", evid)
    return evid


if __name__ == "__main__":
    import json
    print(json.dumps(executar(), indent=2, ensure_ascii=False, default=str))
