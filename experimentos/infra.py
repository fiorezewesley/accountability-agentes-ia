"""Infraestrutura comum dos experimentos: subir/derrubar processos, caminhos e utilitarios."""

from __future__ import annotations

import json
import os
import platform
import socket
import statistics
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import httpx

RAIZ = Path(__file__).resolve().parent.parent
EVID = RAIZ / "evidencias"
PY = sys.executable

sys.path.insert(0, str(RAIZ))


def caminho(nome: str) -> Path:
    EVID.mkdir(exist_ok=True)
    return EVID / nome


def salvar_json(nome: str, obj) -> Path:
    p = caminho(nome)
    p.write_text(json.dumps(obj, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    return p


def porta_ocupada(porta: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", porta)) == 0


def aguardar(url: str, timeout: float = 20.0, proc: subprocess.Popen | None = None) -> None:
    fim = time.time() + timeout
    while time.time() < fim:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"o processo de {url} terminou ao iniciar; veja evidencias/_logs_processos.txt")
        try:
            httpx.get(url, timeout=1)
            return
        except httpx.HTTPError:
            time.sleep(0.15)
    raise TimeoutError(f"servico nao respondeu: {url}")


@contextmanager
def processo(args: list[str], url_pronto: str | None = None, env_extra: dict | None = None):
    if url_pronto:
        porta = int(url_pronto.split(":")[2].split("/")[0])
        if porta_ocupada(porta):
            raise RuntimeError(
                f"A porta {porta} ja esta em uso por outro programa. Descubra qual com "
                f"'sudo ss -ltnp | grep :{porta}' (ou 'docker ps') e encerre-o antes de rodar o laboratorio."
            )
    env = {**os.environ, "PYTHONUNBUFFERED": "1", **(env_extra or {})}
    log = open(caminho("_logs_processos.txt"), "a", encoding="utf-8")
    log.write(f"\n=== {' '.join(args)} ===\n")
    log.flush()
    p = subprocess.Popen(args, cwd=RAIZ, env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        if url_pronto:
            aguardar(url_pronto, proc=p)
        yield p
    finally:
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
        log.close()


def mcp_http(porta: int, host: str = "127.0.0.1", env: dict | None = None):
    return processo([PY, "mcp_server/server.py", "--http", "--host", host, "--port", str(porta)], f"http://127.0.0.1:{porta}/saude", env)


def a2a(porta: int, host: str = "127.0.0.1", env: dict | None = None):
    return processo([PY, "a2a_agent/agent.py", "--host", host, "--port", str(porta)], f"http://127.0.0.1:{porta}/saude", env)


def proxy(alvo: str, porta: int, saida: Path):
    return processo([PY, "ferramentas/proxy_gravador.py", "--alvo", alvo, "--porta", str(porta), "--saida", str(saida)], f"http://127.0.0.1:{porta}/saude")


def ler_jsonl(p: Path) -> list[dict]:
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]


def resumo_ms(amostras: list[float]) -> dict:
    s = sorted(amostras)
    q = lambda f: s[min(len(s) - 1, int(round(f * (len(s) - 1))))]  # noqa: E731
    return {
        "n": len(s),
        "media": round(statistics.mean(s), 3),
        "p50": round(q(0.50), 3),
        "p95": round(q(0.95), 3),
        "p99": round(q(0.99), 3),
        "min": round(s[0], 3),
        "max": round(s[-1], 3),
        "desvio": round(statistics.pstdev(s), 3),
    }


def ambiente() -> dict:
    import importlib.metadata as md

    def v(p):
        try:
            return md.version(p)
        except md.PackageNotFoundError:
            return None

    return {
        "data_execucao": time.strftime("%Y-%m-%d %H:%M:%S %z"),
        "sistema": platform.platform(),
        "python": platform.python_version(),
        "processador": platform.processor() or platform.machine(),
        "cpus": os.cpu_count(),
        "pacotes": {p: v(p) for p in ("mcp", "a2a-sdk", "starlette", "uvicorn", "httpx", "cryptography", "PyJWT")},
    }
