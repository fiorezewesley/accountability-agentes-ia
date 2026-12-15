"""E12 - Vazao sob carga e atraso de rede entre organizacoes (artigo SBRC, Q2 e Q3).

Carga em malha aberta: as acoes sao disparadas em instantes fixos (taxa lambda), sem esperar as anteriores.
Cada acao e uma intencao registrada pela organizacao B seguida do resultado registrado pela organizacao C,
depois que a intencao foi confirmada. A latencia vai do instante programado ate a confirmacao do resultado.

  P   consorcio QBFT com n = 4 validadores, com RTT entre validadores de 0, 50 e 200 ms (tc netem);
  B1  registro centralizado e B2 logs assinados (servicos do E9), sem atraso emulado.

O atraso e aplicado so no trafego entre validadores (sub-rede 172.30.0.0/24), por um conteiner auxiliar que
compartilha a rede de cada validador; o trafego entre o hospedeiro e os nos (172.30.0.1) nao sofre atraso.

Parametros: LAB_TAXAS (1,5,10,20,50), LAB_DURACAO_S (20), LAB_RTTS_MS (0,50,200).
Requer o consorcio com 4 validadores no ar (bash rodar_e12.sh cuida disso) e a imagem lab-netem.
"""

from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
from web3 import Web3

from baselines import b1_central, b2_logs
from core import delegacao as dl
from core.accountability import conta_da_org, id_org
from experimentos.e9_linhas_de_base import OID, P_B1, P_B2, ArqB1, ArqB2, ArqP, Carga, hx
from experimentos.infra import EVID, PY, processo, resumo_ms, salvar_json

TAXAS = [float(x) for x in os.environ.get("LAB_TAXAS", "1,5,10,20,50").split(",")]
DURACAO = float(os.environ.get("LAB_DURACAO_S", 20))
RTTS = [int(x) for x in os.environ.get("LAB_RTTS_MS", "0,50,200").split(",")]
N_VAL = int(os.environ.get("LAB_N_VALIDADORES", 4))
URL = os.environ.get("LAB_BESU_URL", "http://127.0.0.1:18545")
GAS = 300_000
IMAGEM_NETEM = os.environ.get("LAB_IMAGEM_NETEM", "lab-netem")
PROJETO = os.environ.get("LAB_PROJETO_CONSORCIO", "mcp-a2a-lab-consorcio")


# ================================================================== atraso de rede
def _tc(i: int, script: str) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", "run", "--rm", "--net", f"container:{PROJETO}-besu{i}-1", "--cap-add", "NET_ADMIN",
                           IMAGEM_NETEM, "sh", "-c", script], capture_output=True, text=True)


def aplicar_atraso(rtt_ms: int) -> dict:
    """Atraso de rtt/2 na saida de cada validador para os demais (RTT = rtt entre quaisquer dois)."""
    ida = rtt_ms / 2
    for i in range(1, N_VAL + 1):
        _tc(i, "tc qdisc del dev eth0 root 2>/dev/null; true")
        if rtt_ms:
            r = _tc(i, f"tc qdisc add dev eth0 root handle 1: prio bands 3 && "
                       f"tc qdisc add dev eth0 parent 1:3 handle 30: netem delay {ida}ms && "
                       f"tc filter add dev eth0 parent 1:0 protocol ip prio 1 u32 match ip dst 172.30.0.1/32 flowid 1:1 && "
                       f"tc filter add dev eth0 parent 1:0 protocol ip prio 2 u32 match ip dst 172.30.0.0/24 flowid 1:3")
            if r.returncode:
                raise RuntimeError(f"tc falhou no validador {i}: {r.stderr[-500:]}")
    r = _tc(1, "ping -c 5 -q 172.30.0.12 | tail -1")
    medido = None
    if "=" in r.stdout:
        try:
            medido = float(r.stdout.split("=")[1].split("/")[1])
        except (IndexError, ValueError):
            pass
    return {"rtt_configurado_ms": rtt_ms, "rtt_medido_ms": medido}


# ======================================================= observador de blocos (P)
class Observador:
    """Uma unica thread acompanha os blocos novos e entrega os recibos aos que esperam (evita centenas de
    consultas simultaneas de recibo sob carga alta)."""

    def __init__(self, w3: Web3):
        self.w3 = w3
        self.espera: dict[str, tuple[threading.Event, dict]] = {}
        self.trava = threading.Lock()
        self.ativo = True
        self.pool = ThreadPoolExecutor(8)
        self.ultimo = w3.eth.block_number
        threading.Thread(target=self._laco, daemon=True).start()

    def registrar(self, h: str) -> tuple[threading.Event, dict]:
        ev, box = threading.Event(), {}
        with self.trava:
            self.espera[h] = (ev, box)
        return ev, box

    def _recibo(self, h: str, ts: int) -> None:
        r = self.w3.eth.get_transaction_receipt(h)
        with self.trava:
            ev, box = self.espera.pop(h, (None, None))
        if ev:
            box.update({"ok": r["status"] == 1, "bloco": r["blockNumber"], "t": time.perf_counter()})
            ev.set()

    def _laco(self) -> None:
        while self.ativo:
            try:
                n = self.w3.eth.block_number
                for b in range(self.ultimo + 1, n + 1):
                    blk = self.w3.eth.get_block(b)
                    with self.trava:
                        meus = [Web3.to_hex(t) for t in blk["transactions"] if Web3.to_hex(t) in self.espera]
                    list(self.pool.map(lambda h: self._recibo(h, blk["timestamp"]), meus))
                    self.ultimo = b  # so avanca depois de processar o bloco inteiro
            except Exception:  # noqa: BLE001  (no em reorganizacao de rede: tenta de novo)
                pass
            time.sleep(0.1)


class Assinador:
    """Envia as transacoes de uma conta por uma unica thread: as transacoes chegam ao no na ordem dos nonces
    e o cliente usa uma so conexao HTTP por conta (o web3 abre uma conexao por thread, e o Besu limita as
    conexoes simultaneas). Se um envio falhar, confere se o no recebeu a transacao e ressincroniza o nonce."""

    def __init__(self, w3: Web3, conta):
        self.w3, self.conta = w3, conta
        self.fila = ThreadPoolExecutor(1)
        self.chain_id = w3.eth.chain_id
        self.ressincronizar()

    def ressincronizar(self) -> None:
        self.nonce = self.fila.submit(lambda: self.w3.eth.get_transaction_count(self.conta.address, "pending")).result()

    def _enviar(self, chamada, registrar) -> str:
        for tentativa in range(3):
            tx = chamada.build_transaction({"from": self.conta.address, "gas": GAS, "gasPrice": 0,
                                            "chainId": self.chain_id, "nonce": self.nonce})
            raw = self.conta.sign_transaction(tx).raw_transaction
            h = Web3.to_hex(Web3.keccak(raw))
            registrar(h)
            try:
                self.w3.eth.send_raw_transaction(raw)
                self.nonce += 1
                return h
            except Exception:  # noqa: BLE001
                try:
                    self.w3.eth.get_transaction(h)  # o no recebeu, so a resposta se perdeu
                    self.nonce += 1
                    return h
                except Exception:  # noqa: BLE001
                    self.nonce = self.w3.eth.get_transaction_count(self.conta.address, "pending")
                    if tentativa == 2:
                        raise
        raise RuntimeError("envio falhou")

    def enviar(self, chamada, registrar) -> str:
        return self.fila.submit(self._enviar, chamada, registrar).result()


# ================================================================= geradores de carga
def _malha_aberta(taxa: float, acao) -> dict:
    """Dispara `acao(t_programado)` a `taxa` por segundo durante DURACAO; espera as pendentes terminarem."""
    n = int(round(taxa * DURACAO))
    res: list[dict] = []
    trava = threading.Lock()
    workers = int(taxa * 8) + 8

    def tarefa(tp: float) -> None:
        r = acao(tp)
        with trava:
            res.append(r)

    t0 = time.perf_counter() + 0.5
    with ThreadPoolExecutor(workers) as ex:
        for i in range(n):
            tp = t0 + i / taxa
            dt = tp - time.perf_counter()
            if dt > 0:
                time.sleep(dt)
            ex.submit(tarefa, tp)
    ok = [r for r in res if r.get("ok")]
    fins = sorted(r["t_fim"] for r in ok)
    lat = [r["ms"] for r in ok]
    # vazao sustentada: conclusoes por segundo entre a primeira e a ultima conclusao
    vazao = (len(fins) - 1) / (fins[-1] - fins[0]) if len(fins) > 2 and fins[-1] > fins[0] else 0.0
    return {"taxa_alvo": taxa, "acoes": n, "concluidas": len(ok), "falhas": n - len(ok),
            "vazao_acoes_s": round(vazao, 2),
            "latencia_ms": resumo_ms(lat) if len(lat) > 1 else None,
            "motivos_falha": sorted({str(r.get("motivo")) for r in res if not r.get("ok")})[:5]}


def carga_p(arq: ArqP, carga: Carga, d2: str) -> callable:
    w3 = arq.l.w3
    obs = Observador(w3)
    sb, sc = Assinador(w3, conta_da_org("B")), Assinador(w3, conta_da_org("C"))
    f = arq.l.f()
    folha = dl.resumo_jws(d2)

    def enviar_e_esperar(assinador, chamada, prazo=120) -> dict:
        reg = {}
        assinador.enviar(chamada, lambda h: reg.update(zip(("ev", "box"), obs.registrar(h))))
        ev, box = reg["ev"], reg["box"]
        if not ev.wait(prazo):
            return {"ok": False, "motivo": "sem recibo no prazo"}
        return box

    def acao(tp: float) -> dict:
        try:
            nu = os.urandom(32)
            ri = enviar_e_esperar(sb, f.registrarIntencao(nu, folha, dl.BIT["emitir_pedido"], os.urandom(32), id_org("C")))
            if not ri.get("ok"):
                return {"ok": False, "motivo": f"intencao: {ri.get('motivo', 'revertida')}"}
            rr = enviar_e_esperar(sc, f.registrarResultado(nu, os.urandom(32)))
            if not rr.get("ok"):
                return {"ok": False, "motivo": f"resultado: {rr.get('motivo', 'revertido')}"}
            return {"ok": True, "ms": round((rr["t"] - tp) * 1000, 2), "t_fim": rr["t"],
                    "blocos": rr["bloco"] - ri["bloco"]}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "motivo": type(e).__name__ + ": " + str(e)[:80]}

    acao.parar = lambda: setattr(obs, "ativo", False)  # type: ignore[attr-defined]
    acao.ressincronizar = lambda: (sb.ressincronizar(), sc.ressincronizar())  # type: ignore[attr-defined]
    return acao


def carga_http(arq, d2: str) -> callable:
    local = threading.local()
    folha = hx(dl.resumo_jws(d2))

    def cli() -> httpx.Client:
        if not hasattr(local, "c"):
            local.c = httpx.Client(timeout=30)
        return local.c

    def post(org: str, op: str, args: dict) -> dict:
        if arq.nome == "B1":
            return cli().post(f"{arq.url}/op", json={"op": op, "args": args},
                              headers={"authorization": f"Bearer {b1_central.token_da_org(OID[org])}"}).json()
        return cli().post(f"{arq.url}/log/{OID[org]}/anexar", json={"op": op, "args": args},
                          headers={"authorization": f"Bearer {b2_logs.token_da_org(OID[org])}"}).json()

    def acao(tp: float) -> dict:
        try:
            nu = hx(os.urandom(32))
            r = post("B", "registrarIntencao", {"nu": nu, "delegacao": folha, "capacidade": dl.BIT["emitir_pedido"],
                                                "h_req": hx(os.urandom(32)), "org_exec": OID["C"]})
            if not r.get("ok"):
                return {"ok": False, "motivo": r.get("motivo")}
            r = post("C", "registrarResultado", {"nu": nu, "h_res": hx(os.urandom(32))})
            t = time.perf_counter()
            return {"ok": bool(r.get("ok")), "motivo": r.get("motivo"), "ms": round((t - tp) * 1000, 2), "t_fim": t}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "motivo": type(e).__name__}

    return acao


def _cadeia(carga: Carga, sem: str) -> str:
    princ, ag_a = carga.agente("principal", "A", sem), carga.agente("agente-a", "A", sem)
    ag_b = carga.agente("agente-b", "B", sem)
    t = int(carga.a.agora())
    d1, _ = carga.delegar(princ, ag_a, ["emitir_pedido", "consultar_preco"], t - 60, t + 7200, None)
    d2, _ = carga.delegar(ag_a, ag_b, ["emitir_pedido"], t - 60, t + 7200, d1)
    return d2


def _varrer(nome: str, acao, extra: dict | None = None) -> list[dict]:
    out = []
    for taxa in TAXAS:
        if hasattr(acao, "ressincronizar"):
            acao.ressincronizar()  # cada nivel parte do nonce que o no conhece: uma falha nao contamina o seguinte
        r = {"arquitetura": nome, **(extra or {}), **_malha_aberta(taxa, acao)}
        lat = r["latencia_ms"] or {}
        print(f"[e12] {nome} {extra or ''} {taxa:>4} acoes/s: vazao {r['vazao_acoes_s']}, p50 {lat.get('p50')} ms, "
              f"p95 {lat.get('p95')} ms, falhas {r['falhas']}", flush=True)
        out.append(r)
        time.sleep(3)  # esvazia filas entre niveis
    return out


def executar() -> dict:
    evid: dict = {"parametros": {"taxas": TAXAS, "duracao_s": DURACAO, "rtts_ms": RTTS, "n_validadores": N_VAL}}
    if os.environ.get("LAB_SEM_NETEM") != "1" and any(RTTS):
        # verificacao previa: falha agora, e nao depois de 10 minutos de carga
        teste = aplicar_atraso(50)
        aplicar_atraso(0)
        if teste["rtt_medido_ms"] is None or teste["rtt_medido_ms"] < 40:
            raise RuntimeError(f"atraso nao aplicado corretamente entre validadores: {teste}")
        evid["verificacao_netem"] = teste
        print(f"[e12] netem ok: RTT configurado 50 ms, medido {teste['rtt_medido_ms']} ms", flush=True)
    niveis = []
    orgs = ",".join(OID.values())
    (EVID / "_b2").mkdir(exist_ok=True)
    with processo([PY, "baselines/b1_central.py", "--port", str(P_B1), "--banco", str(EVID / "_b1_carga.sqlite"),
                   "--orgs", orgs], f"http://127.0.0.1:{P_B1}/saude"), \
         processo([PY, "baselines/b2_logs.py", "--port", str(P_B2), "--dir", str(EVID / "_b2_carga"), "--orgs", orgs],
                  f"http://127.0.0.1:{P_B2}/saude", {"LAB_B2_T_PUB": "5"}):
        for Arq in (ArqB1, ArqB2):
            a = Arq()
            a.preparar()
            d2 = _cadeia(Carga(a), "e12")
            niveis += _varrer(a.nome, carga_http(a, d2), {"rtt_ms": 0})

    a = ArqP(URL)
    evid["implantacao"] = a.preparar()
    d2 = _cadeia(Carga(a), "e12")
    acao = carga_p(a, Carga(a), d2)
    evid["atraso"] = []
    try:
        for rtt in RTTS:
            info = aplicar_atraso(rtt) if os.environ.get("LAB_SEM_NETEM") != "1" else {"rtt_configurado_ms": rtt,
                                                                                       "rtt_medido_ms": None}
            evid["atraso"].append(info)
            print(f"[e12] P com RTT {rtt} ms entre validadores (medido: {info['rtt_medido_ms']} ms)", flush=True)
            niveis += _varrer("P", acao, {"rtt_ms": rtt, "rtt_medido_ms": info["rtt_medido_ms"]})
    finally:
        if os.environ.get("LAB_SEM_NETEM") != "1":
            aplicar_atraso(0)
        acao.parar()
    evid["niveis"] = niveis
    salvar_json("e12_carga.json", evid)
    return evid


if __name__ == "__main__":
    r = executar()
    for x in r["niveis"]:
        print(x["arquitetura"], x["rtt_ms"], x["taxa_alvo"], x["vazao_acoes_s"], (x["latencia_ms"] or {}).get("p50"))
