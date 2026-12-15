"""Wrapper que intercepta o canal stdio de um servidor MCP e grava as mensagens JSON-RPC.

    python ferramentas/stdio_tee.py <arquivo_saida.jsonl> -- <comando do servidor...>

O cliente MCP fala com este processo como se fosse o servidor; cada linha
(mensagem JSON-RPC) que passa em cada direcao e registrada.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time


def main() -> None:
    saida = sys.argv[1]
    cmd = sys.argv[sys.argv.index("--") + 1:]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    trava = threading.Lock()
    t0 = time.perf_counter()
    arq = open(saida, "w", encoding="utf-8")

    def registrar(direcao: str, linha: bytes) -> None:
        try:
            msg = json.loads(linha)
        except ValueError:
            msg = linha.decode("utf-8", "replace")
        with trava:
            arq.write(json.dumps({"t_ms": round((time.perf_counter() - t0) * 1000, 3), "direcao": direcao, "bytes": len(linha), "msg": msg}, ensure_ascii=False) + "\n")
            arq.flush()

    def cliente_para_servidor():
        for linha in sys.stdin.buffer:
            registrar("cliente->servidor", linha.rstrip(b"\n"))
            proc.stdin.write(linha)
            proc.stdin.flush()
        proc.stdin.close()

    threading.Thread(target=cliente_para_servidor, daemon=True).start()
    for linha in proc.stdout:
        registrar("servidor->cliente", linha.rstrip(b"\n"))
        sys.stdout.buffer.write(linha)
        sys.stdout.buffer.flush()
    proc.wait()
    arq.close()


if __name__ == "__main__":
    main()
