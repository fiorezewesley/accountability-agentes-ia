"""Linha de base B1: registro centralizado sob um unico administrador (artigo SBRC, Q3).

Um servico HTTP com SQLite aplica as mesmas regras do Algoritmo 1 (core/regras.py) na aplicacao.
Cada organizacao se autentica com um token; o administrador detem o banco. O servidor recusa as
operacoes que violam as regras e registra a recusa (como faria um operador honesto), mas nada impede
o administrador de alterar o banco diretamente: as funcoes adm_* abaixo fazem isso, para os cenarios
V1 a V4 do E9.

    python baselines/b1_central.py --port 18071 --banco evidencias/_b1.sqlite
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.regras import Delegacao, Intencao, Regras, Violacao  # noqa: E402

TOKEN_ADMIN = hashlib.sha256(b"b1-admin").hexdigest()

ESQUEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
CREATE TABLE IF NOT EXISTS orgs(org TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS agentes(h TEXT PRIMARY KEY, org TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS delegacoes(h TEXT PRIMARY KEY, emissor TEXT, sujeito TEXT, pai TEXT, escopo TEXT,
    inicio INTEGER, fim INTEGER, revogada REAL, profundidade INTEGER);
CREATE TABLE IF NOT EXISTS intencoes(nu TEXT PRIMARY KEY, delegacao TEXT, org_exec TEXT, capacidade INTEGER,
    h_req TEXT, marca REAL, estado INTEGER, h_res TEXT);
CREATE TABLE IF NOT EXISTS eventos(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, org TEXT, op TEXT, chave TEXT,
    args TEXT);
CREATE TABLE IF NOT EXISTS recusas(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, org TEXT, op TEXT, motivo TEXT,
    args TEXT);
CREATE TABLE IF NOT EXISTS ocultos(auditor TEXT, tabela TEXT, chave TEXT);
"""


def token_da_org(org: str) -> str:
    return hashlib.sha256(f"b1-token:{org}".encode()).hexdigest()


class RepoSQLite:
    """Mesma interface de core.regras.Memoria, sobre o banco do B1."""

    def __init__(self, con: sqlite3.Connection):
        self.c = con

    def _um(self, sql, *a):
        return self.c.execute(sql, a).fetchone()

    def tem_org(self, org):
        return self._um("SELECT 1 FROM orgs WHERE org=?", org) is not None

    def add_org(self, org):
        self.c.execute("INSERT INTO orgs VALUES(?)", (org,))

    def org_do_agente(self, h):
        r = self._um("SELECT org FROM agentes WHERE h=?", h)
        return r[0] if r else None

    def add_agente(self, h, org):
        self.c.execute("INSERT INTO agentes VALUES(?,?)", (h, org))

    def delegacao(self, h):
        r = self._um("SELECT emissor,sujeito,pai,escopo,inicio,fim,revogada,profundidade FROM delegacoes WHERE h=?", h)
        return Delegacao(r[0], r[1], r[2], int(r[3]), r[4], r[5], r[6], r[7]) if r else None

    def add_delegacao(self, h, d):
        self.c.execute("INSERT INTO delegacoes VALUES(?,?,?,?,?,?,?,?,?)",
                       (h, d.emissor, d.sujeito, d.pai, str(d.escopo), d.inicio, d.fim, d.revogada, d.profundidade))

    def marcar_revogada(self, h, marca):
        self.c.execute("UPDATE delegacoes SET revogada=? WHERE h=?", (marca, h))

    def intencao(self, nu):
        r = self._um("SELECT delegacao,org_exec,capacidade,h_req,marca,estado,h_res FROM intencoes WHERE nu=?", nu)
        return Intencao(*r) if r else None

    def add_intencao(self, nu, i):
        self.c.execute("INSERT INTO intencoes VALUES(?,?,?,?,?,?,?,?)",
                       (nu, i.delegacao, i.org_executora, i.capacidade, i.h_req, i.marca, i.estado, i.h_res))

    def concluir(self, nu, h_res):
        self.c.execute("UPDATE intencoes SET estado=2, h_res=? WHERE nu=?", (h_res, nu))


def abrir(banco: str | Path) -> sqlite3.Connection:
    con = sqlite3.connect(str(banco), check_same_thread=False, isolation_level=None)
    con.executescript(ESQUEMA)
    return con


def criar_app(banco: str | Path, orgs: list[str]):
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    con = abrir(banco)
    trava = threading.Lock()
    tokens = {token_da_org(o): o for o in orgs}

    def _org(req: Request) -> str | None:
        tok = req.headers.get("authorization", "").removeprefix("Bearer ").strip()
        return "admin" if tok == TOKEN_ADMIN else tokens.get(tok)

    async def op(req: Request) -> JSONResponse:
        org = _org(req)
        if org is None:
            return JSONResponse({"ok": False, "motivo": "nao autenticado"}, status_code=401)
        corpo = await req.json()
        nome, args = corpo["op"], corpo.get("args", {})
        if nome == "registrarOrganizacao" and org != "admin":
            return JSONResponse({"ok": False, "motivo": "governanca: nao autorizado"})
        with trava:
            agora = time.time()
            try:
                con.execute("BEGIN IMMEDIATE")
                seq = con.execute("SELECT COALESCE(MAX(seq),0)+1 FROM eventos").fetchone()[0]
                Regras(RepoSQLite(con)).aplicar(org, nome, args, agora, seq)
                chave = args.get("h") or args.get("nu") or args.get("org")
                con.execute("INSERT INTO eventos(ts,org,op,chave,args) VALUES(?,?,?,?,?)",
                            (agora, org, nome, chave, json.dumps(args, sort_keys=True)))
                con.execute("COMMIT")
                return JSONResponse({"ok": True, "seq": seq, "ts": agora})
            except Violacao as v:
                con.execute("ROLLBACK")
                con.execute("INSERT INTO recusas(ts,org,op,motivo,args) VALUES(?,?,?,?,?)",
                            (agora, org, nome, v.motivo, json.dumps(args, sort_keys=True)))
                return JSONResponse({"ok": False, "motivo": v.motivo})

    async def auditoria(req: Request) -> JSONResponse:
        """Visao do auditor. O administrador pode ocultar linhas para um auditor (tabela ocultos)."""
        aud = req.headers.get("x-auditor", "")
        with trava:
            ocultos = {(t, k) for t, k in con.execute("SELECT tabela,chave FROM ocultos WHERE auditor=?", (aud,))}
            out = {}
            for tabela, chave in (("agentes", "h"), ("delegacoes", "h"), ("intencoes", "nu"), ("eventos", "chave"),
                                  ("recusas", "seq")):
                cur = con.execute(f"SELECT * FROM {tabela}")
                cols = [c[0] for c in cur.description]
                out[tabela] = [dict(zip(cols, r)) for r in cur.fetchall() if (tabela, str(r[cols.index(chave)])) not in ocultos]
            # revogacao oculta: a delegacao aparece ativa e o evento de revogacao some, uma historia coerente
            for t, k in ocultos:
                if t == "revogacao":
                    for d in out["delegacoes"]:
                        if d["h"] == k:
                            d["revogada"] = None
                    out["eventos"] = [e for e in out["eventos"] if not (e["op"] == "revogar" and e["chave"] == k)]
        return JSONResponse(out)

    async def saude(_: Request) -> JSONResponse:
        return JSONResponse({"ok": True, "servico": "b1"})

    return Starlette(routes=[Route("/op", op, methods=["POST"]), Route("/auditoria", auditoria), Route("/saude", saude)])


# ------------------------------------------------- acoes do administrador (V1 a V4)
def adm_alterar_resultado(banco, nu: str, novo_h_res: str) -> None:
    """V1: altera retroativamente o resumo do resultado de uma acao."""
    with abrir(banco) as c:
        c.execute("UPDATE intencoes SET h_res=? WHERE nu=?", (novo_h_res, nu))


def adm_remover_acao(banco, nu: str) -> None:
    """V2: apaga uma acao executada (intencao, resultado e eventos)."""
    with abrir(banco) as c:
        c.execute("DELETE FROM intencoes WHERE nu=?", (nu,))
        c.execute("DELETE FROM eventos WHERE chave=?", (nu,))


def adm_ocultar(banco, auditor: str, tabela: str, chave: str) -> None:
    """V3: passa a mostrar a um auditor uma historia sem a linha indicada. tabela="revogacao" mostra a
    delegacao `chave` como ativa e esconde o evento da revogacao."""
    with abrir(banco) as c:
        c.execute("INSERT INTO ocultos VALUES(?,?,?)", (auditor, tabela, chave))


def adm_inserir_acao_antedatada(banco, org: str, nu: str, delegacao: str, capacidade: int, h_req: str, org_exec: str,
                               antes_de_seq: int) -> None:
    """V4: grava, sem passar pelas regras, uma acao com posicao anterior a uma revogacao ja registrada.
    Desloca os eventos a partir de `antes_de_seq` para abrir espaco, como faria quem controla o banco."""
    with abrir(banco) as c:
        ts = c.execute("SELECT ts FROM eventos WHERE seq=?", (antes_de_seq,)).fetchone()[0] - 0.001
        c.execute("UPDATE eventos SET seq = -seq - 1 WHERE seq >= ?", (antes_de_seq,))
        c.execute("UPDATE eventos SET seq = -seq WHERE seq < 0")
        c.execute("UPDATE delegacoes SET revogada = revogada + 1 WHERE revogada >= ?", (antes_de_seq,))
        c.execute("UPDATE intencoes SET marca = marca + 1 WHERE marca >= ?", (antes_de_seq,))
        c.execute("INSERT INTO intencoes VALUES(?,?,?,?,?,?,?,?)",
                  (nu, delegacao, org_exec, capacidade, h_req, antes_de_seq, 1, None))
        c.execute("INSERT INTO eventos(seq,ts,org,op,chave,args) VALUES(?,?,?,?,?,?)",
                  (antes_de_seq, ts, org, "registrarIntencao", nu, json.dumps({"nu": nu, "delegacao": delegacao,
                   "capacidade": capacidade, "h_req": h_req, "org_exec": org_exec}, sort_keys=True)))


def main() -> None:
    import uvicorn

    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18071)
    ap.add_argument("--banco", required=True)
    ap.add_argument("--orgs", required=True, help="identificadores das organizacoes, separados por virgula")
    a = ap.parse_args()
    for suf in ("", "-wal", "-shm"):
        Path(a.banco + suf).unlink(missing_ok=True)
    uvicorn.run(criar_app(a.banco, a.orgs.split(",")), host=a.host, port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
