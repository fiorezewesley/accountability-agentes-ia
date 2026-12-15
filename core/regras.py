"""Regras do Algoritmo 1 fora da cadeia, para as linhas de base B1 e B2 (artigo SBRC, Q3).

Reproduz o contrato RegistroAccountability operacao por operacao, inclusive as mensagens de recusa,
para que a diferenca entre P, B1 e B2 venha de quem guarda o registro e de quem decide a ordem,
e nao das regras. O teste diferencial em experimentos/e9_linhas_de_base.py confere a equivalencia.

O estado fica num repositorio plugavel: Memoria (auditor de B2) ou o SQLite do servidor B1.
`marca` e a posicao da operacao (numero de sequencia ou instante), usada como "bloco" da revogacao.
"""

from __future__ import annotations

from dataclasses import dataclass

PROFUNDIDADE_MAXIMA = 8


class Violacao(Exception):
    """Operacao recusada pelas regras. `motivo` usa o mesmo texto do contrato."""

    def __init__(self, motivo: str):
        super().__init__(motivo)
        self.motivo = motivo

    @property
    def ameaca(self) -> str:
        return self.motivo.split(":")[0] if self.motivo[:1] == "A" and ":" in self.motivo else "--"


@dataclass
class Delegacao:
    emissor: str
    sujeito: str
    pai: str | None
    escopo: int
    inicio: int
    fim: int
    revogada: float | None
    profundidade: int


@dataclass
class Intencao:
    delegacao: str
    org_executora: str
    capacidade: int
    h_req: str
    marca: float
    estado: int  # 1 aberta, 2 concluida
    h_res: str | None = None


class Memoria:
    """Repositorio em memoria. A interface e a mesma do repositorio SQLite do B1."""

    def __init__(self, orgs: set[str] | None = None):
        self.orgs: set[str] = set(orgs or ())
        self.agentes: dict[str, str] = {}
        self.delegacoes: dict[str, Delegacao] = {}
        self.intencoes: dict[str, Intencao] = {}

    def tem_org(self, org: str) -> bool:
        return org in self.orgs

    def add_org(self, org: str) -> None:
        self.orgs.add(org)

    def org_do_agente(self, h: str) -> str | None:
        return self.agentes.get(h)

    def add_agente(self, h: str, org: str) -> None:
        self.agentes[h] = org

    def delegacao(self, h: str) -> Delegacao | None:
        return self.delegacoes.get(h)

    def add_delegacao(self, h: str, d: Delegacao) -> None:
        self.delegacoes[h] = d

    def marcar_revogada(self, h: str, marca: float) -> None:
        self.delegacoes[h].revogada = marca

    def intencao(self, nu: str) -> Intencao | None:
        return self.intencoes.get(nu)

    def add_intencao(self, nu: str, i: Intencao) -> None:
        self.intencoes[nu] = i

    def concluir(self, nu: str, h_res: str) -> None:
        self.intencoes[nu].estado = 2
        self.intencoes[nu].h_res = h_res


class Regras:
    """Aplica as regras sobre um repositorio. `org` e a organizacao autenticada que envia a operacao."""

    def __init__(self, repo):
        self.r = repo

    def registrar_organizacao(self, org: str) -> None:
        if not org or self.r.tem_org(org):
            raise Violacao("governanca: org ou conta invalida")
        self.r.add_org(org)

    def registrar_agente(self, org: str, h: str) -> None:
        if not self.r.tem_org(org):
            raise Violacao("A4: conta sem organizacao")
        if self.r.org_do_agente(h) is not None:
            raise Violacao("A4: agente ja registrado")
        self.r.add_agente(h, org)

    def registrar_delegacao(self, org: str, h: str, emissor: str, sujeito: str, pai: str | None, escopo: int,
                            inicio: int, fim: int, agora: float) -> None:
        if not self.r.tem_org(org) or self.r.org_do_agente(emissor) != org:
            raise Violacao("A4: emissor nao pertence a organizacao")
        if self.r.org_do_agente(sujeito) is None:
            raise Violacao("A4: sujeito nao registrado")
        if not h or self.r.delegacao(h) is not None:
            raise Violacao("A5: credencial ja registrada")
        if escopo == 0 or inicio >= fim:
            raise Violacao("credencial malformada")
        prof = 1
        if pai:
            p = self.r.delegacao(pai)
            if p is None:
                raise Violacao("A1: pai inexistente")
            if p.sujeito != emissor:
                raise Violacao("A1: emissor nao e o sujeito do pai")
            if escopo & ~p.escopo:
                raise Violacao("A1: escopo excede o do pai")
            if inicio < p.inicio or fim > p.fim:
                raise Violacao("A1: vigencia excede a do pai")
            if p.profundidade >= PROFUNDIDADE_MAXIMA:
                raise Violacao("A1: profundidade maxima")
            self._exigir_cadeia_valida(pai, agora)
            prof = p.profundidade + 1
        self.r.add_delegacao(h, Delegacao(emissor, sujeito, pai or None, escopo, inicio, fim, None, prof))

    def revogar(self, org: str, h: str, marca: float) -> None:
        d = self.r.delegacao(h)
        if d is None:
            raise Violacao("credencial inexistente")
        if not self.r.tem_org(org) or self.r.org_do_agente(d.emissor) != org:
            raise Violacao("A4: so a organizacao emissora revoga")
        if d.revogada is not None:
            raise Violacao("credencial ja revogada")
        self.r.marcar_revogada(h, marca)

    def registrar_intencao(self, org: str, nu: str, delegacao: str, capacidade: int, h_req: str, org_exec: str,
                           agora: float, marca: float) -> None:
        d = self.r.delegacao(delegacao)
        if d is None:
            raise Violacao("credencial inexistente")
        if not self.r.tem_org(org) or self.r.org_do_agente(d.sujeito) != org:
            raise Violacao("A4: intencao fora da organizacao do sujeito")
        if self.r.intencao(nu) is not None:
            raise Violacao("A5: identificador de acao ja usado")
        if not (d.escopo >> capacidade) & 1:
            raise Violacao("A1: capacidade fora do escopo")
        if not org_exec:
            raise Violacao("organizacao executora invalida")
        self._exigir_cadeia_valida(delegacao, agora)
        self.r.add_intencao(nu, Intencao(delegacao, org_exec, capacidade, h_req, marca, 1))

    def registrar_resultado(self, org: str, nu: str, h_res: str) -> None:
        i = self.r.intencao(nu)
        if i is None or i.estado != 1:
            raise Violacao("intencao inexistente ou concluida")
        if org != i.org_executora:
            raise Violacao("A4: resultado fora da organizacao executora")
        self.r.concluir(nu, h_res)

    def cadeia_valida(self, h: str, agora: float) -> tuple[int, str | None]:
        """0 valida; 1 inexistente; 2 revogada; 3 fora da vigencia (mesmos codigos do contrato)."""
        x = h
        while x:
            d = self.r.delegacao(x)
            if d is None:
                return 1, x
            if d.revogada is not None:
                return 2, x
            if agora < d.inicio or agora > d.fim:
                return 3, x
            x = d.pai
        return 0, None

    def _exigir_cadeia_valida(self, h: str, agora: float) -> None:
        c, _ = self.cadeia_valida(h, agora)
        if c == 1:
            raise Violacao("A1: cadeia com elo inexistente")
        if c == 2:
            raise Violacao("A2: cadeia revogada")
        if c == 3:
            raise Violacao("A2: cadeia fora da vigencia")

    # despacho por nome, usado pelos servicos B1 e B2 e pelo auditor de B2
    def aplicar(self, org: str, op: str, args: dict, agora: float, marca: float) -> None:
        if op == "registrarOrganizacao":
            return self.registrar_organizacao(args["org"])
        if op == "registrarAgente":
            return self.registrar_agente(org, args["h"])
        if op == "registrarDelegacao":
            return self.registrar_delegacao(org, args["h"], args["emissor"], args["sujeito"], args.get("pai"),
                                            int(args["escopo"]), int(args["inicio"]), int(args["fim"]), agora)
        if op == "revogar":
            return self.revogar(org, args["h"], marca)
        if op == "registrarIntencao":
            return self.registrar_intencao(org, args["nu"], args["delegacao"], int(args["capacidade"]),
                                           args["h_req"], args["org_exec"], agora, marca)
        if op == "registrarResultado":
            return self.registrar_resultado(org, args["nu"], args["h_res"])
        raise Violacao(f"operacao desconhecida: {op}")
