"""Gera graficos (PNG) e evidencias/RELATORIO.md a partir dos JSONs dos experimentos."""

from __future__ import annotations

import json

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from experimentos.infra import EVID, caminho  # noqa: E402

# Paleta categorica validada (slot 1 azul = MCP, slot 2 laranja = A2A) e tinta neutra
COR = {"MCP": "#2a78d6", "A2A": "#eb6834"}
SUPERFICIE, TINTA, TINTA2, MUDO, GRADE, EIXO = "#fcfcfb", "#0b0b0b", "#52514e", "#898781", "#e1e0d9", "#c3c2b7"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 10, "text.color": TINTA, "axes.labelcolor": TINTA2,
    "axes.edgecolor": EIXO, "xtick.color": MUDO, "ytick.color": TINTA2, "figure.facecolor": SUPERFICIE,
    "axes.facecolor": SUPERFICIE, "savefig.facecolor": SUPERFICIE,
})


def _ler(nome: str):
    p = EVID / nome
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def _familia(nome: str) -> str:
    return "A2A" if nome.startswith("A2A") else "MCP"


def _eixo_limpo(ax, titulo_x: str) -> None:
    for lado in ("top", "right", "left"):
        ax.spines[lado].set_visible(False)
    ax.xaxis.grid(True, color=GRADE, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)
    ax.set_xlabel(titulo_x)


def _legenda(fig) -> None:
    from matplotlib.patches import Patch
    fig.legend(handles=[Patch(color=COR[k], label=k) for k in ("MCP", "A2A")], loc="upper right",
               frameon=False, ncol=2, bbox_to_anchor=(0.98, 0.99))


def grafico_latencia_quente(e3: dict) -> str:
    ops = ["hash_sha256", "verificar_credencial"]
    trs = ["MCP stdio", "MCP HTTP 2026-07-28", "MCP HTTP legado", "A2A JSON-RPC"]
    fig, eixos = plt.subplots(1, 2, figsize=(10, 3.6), sharex=True)
    xmax = max(e3["quente"][f"{t} | {o}"]["p95"] for t in trs for o in ops) * 1.3
    for ax, op in zip(eixos, ops):
        for i, tr in enumerate(reversed(trs)):
            s = e3["quente"][f"{tr} | {op}"]
            ax.barh(i, s["p50"], height=0.55, color=COR[_familia(tr)], edgecolor=SUPERFICIE, linewidth=2)
            ax.plot([s["p50"], s["p95"]], [i, i], color=TINTA2, linewidth=1.2)
            ax.plot([s["p95"]], [i], marker="|", markersize=9, color=TINTA2)
            ax.text(s["p95"] + xmax * 0.02, i, f"{s['p50']:.2f} ms", va="center", fontsize=9, color=TINTA)
        ax.set_yticks(range(len(trs)), list(reversed(trs)))
        ax.set_title(op, loc="left", fontsize=10, color=TINTA2)
        ax.set_xlim(0, xmax)
        _eixo_limpo(ax, "ms por chamada (barra = p50, linha até p95)")
    n = e3["parametros"]["N_quente"]
    fig.suptitle(f"Latência com sessão aberta (n={n} por cenário, localhost)", x=0.01, ha="left", fontsize=12)
    _legenda(fig)
    fig.tight_layout(rect=(0, 0, 1, 0.93))
    p = caminho("grafico_latencia_quente.png")
    fig.savefig(p, dpi=160)
    plt.close(fig)
    return p.name


def grafico_latencia_fria(e3: dict) -> str:
    # stdio inclui subir um processo Python: outra ordem de grandeza, fica fora da escala e vai em nota
    itens = sorted(((k, v) for k, v in e3["frio"].items() if "stdio" not in k), key=lambda kv: kv[1]["p50"])
    stdio = next((v for k, v in e3["frio"].items() if "stdio" in k), None)
    fig, ax = plt.subplots(figsize=(10, 3.2))
    xmax = max(s["p95"] for _, s in itens) * 1.25
    for i, (nome, s) in enumerate(itens):
        ax.barh(i, s["p50"], height=0.55, color=COR[_familia(nome)], edgecolor=SUPERFICIE, linewidth=2)
        ax.plot([s["p50"], s["p95"]], [i, i], color=TINTA2, linewidth=1.2)
        ax.plot([s["p95"]], [i], marker="|", markersize=9, color=TINTA2)
        ax.text(s["p95"] + xmax * 0.015, i, f"{s['p50']:.1f} ms", va="center", fontsize=9)
    ax.set_yticks(range(len(itens)), [k for k, _ in itens])
    ax.set_xlim(0, xmax)
    _eixo_limpo(ax, "ms até a primeira resposta (barra = p50, linha até p95)")
    fig.suptitle(f"Partida a frio: abrir conexão/sessão + 1 chamada (n={e3['parametros']['N_frio']})", x=0.01, ha="left", fontsize=12)
    if stdio:
        fig.text(0.01, 0.01, f"Fora da escala: MCP stdio, que inclui iniciar o processo do servidor, p50 = {stdio['p50']:.0f} ms.",
                 fontsize=8.5, color=TINTA2)
    _legenda(fig)
    fig.tight_layout(rect=(0, 0.05, 1, 0.92))
    p = caminho("grafico_latencia_fria.png")
    fig.savefig(p, dpi=160)
    plt.close(fig)
    return p.name


def grafico_trafego(e2: dict) -> str:
    nomes = [k for k in e2 if "stdio" not in k and "Task" not in k]
    fig, eixos = plt.subplots(1, 2, figsize=(10, 3.4), sharey=True)
    for ax, (chave, titulo) in zip(eixos, [("round_trips_http", "requisições HTTP"), ("total_bytes", "bytes no fio (envio + resposta)")]):
        for i, n in enumerate(reversed(nomes)):
            v = e2[n]["round_trips_http"] if chave == "round_trips_http" else e2[n]["bytes_enviados"] + e2[n]["bytes_recebidos"]
            ax.barh(i, v, height=0.55, color=COR[_familia(n)], edgecolor=SUPERFICIE, linewidth=2)
            ax.text(v * 1.02, i, f"{v:,}".replace(",", "."), va="center", fontsize=9)
        ax.set_yticks(range(len(nomes)), list(reversed(nomes)))
        ax.set_title(titulo, loc="left", fontsize=10, color=TINTA2)
        _eixo_limpo(ax, "")
        ax.set_xlim(right=ax.get_xlim()[1] * 1.18)
    fig.suptitle("Mesma tarefa (descobrir, emitir, verificar), gravada por proxy", x=0.01, ha="left", fontsize=12)
    _legenda(fig)
    fig.tight_layout(rect=(0, 0, 1, 0.92))
    p = caminho("grafico_trafego.png")
    fig.savefig(p, dpi=160)
    plt.close(fig)
    return p.name


def grafico_trilha(e6: dict) -> str:
    """Linha do tempo em duas faixas (quem fez), eixo x em blocos (quando)."""
    trilha = e6["ciclo"]["7_trilha_de_auditoria_via_mcp"]["trilha"]
    emissor = e6["ciclo"]["2_ancorada_via_mcp"]["conta"]
    faixas = {"MCP": 1, "A2A": 0}
    nomes = {1: "Emissor\n(servidor MCP)", 0: "Verificador\n(agente A2A)"}
    b0, b1 = trilha[0]["bloco"], trilha[-1]["bloco"]
    t0 = trilha[0]["quando"]

    fig, ax = plt.subplots(figsize=(10, 3.4))
    for y in faixas.values():
        ax.axhline(y, color=GRADE, linewidth=1, zorder=0)
    xs, ys = [], []
    for ev in trilha:
        quem = "MCP" if ev["conta"] == emissor else "A2A"
        x, y = ev["bloco"], faixas[quem]
        xs.append(x)
        ys.append(y)
        falhou = "FALHOU" in ev["tipo"]
        rotulo = {"ANCORADA": "credencial ancorada", "REVOGADA": "credencial revogada"}.get(ev["tipo"])
        if rotulo is None:
            rotulo = "verificação recusada:\nrevogada pelo emissor" if falhou else "verificação OK"
        ax.scatter([x], [y], s=150, marker="X" if falhou else "o", color=COR[quem],
                   edgecolor=SUPERFICIE, linewidth=2, zorder=3)
        ax.annotate(rotulo, (x, y), xytext=(0, 14 if y else -16), textcoords="offset points",
                    ha="center", va="bottom" if y else "top", fontsize=9, color=TINTA)
    ax.plot(xs, ys, color=EIXO, linewidth=1, linestyle=(0, (2, 2)), zorder=1)  # sequencia causal

    ax.set_yticks(list(nomes), [nomes[k] for k in nomes])
    ax.set_ylim(-0.8, 1.55)
    ax.set_xlim(b0 - 0.6, b1 + 0.6)
    ax.set_xticks(range(b0, b1 + 1), [f"bloco {b}\nt+{int(q - t0)} s" for b, q in
                                       sorted({(t["bloco"], t["quando"]) for t in trilha})] if len({t["bloco"] for t in trilha}) == b1 - b0 + 1
                  else [f"bloco {b}" for b in range(b0, b1 + 1)])
    for lado in ("top", "right", "left"):
        ax.spines[lado].set_visible(False)
    ax.spines["bottom"].set_color(EIXO)
    ax.tick_params(axis="y", length=0)
    ax.tick_params(axis="x", colors=MUDO)
    fig.suptitle("Trilha de auditoria on-chain de uma credencial (Besu QBFT)", x=0.01, ha="left", fontsize=12)
    fig.text(0.01, 0.885, "Cada ponto é uma transação gravada em bloco; o X marca a verificação recusada.",
             fontsize=9, color=TINTA2)
    fig.tight_layout(rect=(0, 0, 1, 0.86))
    p = caminho("grafico_trilha_besu.png")
    fig.savefig(p, dpi=160)
    plt.close(fig)
    return p.name


def _tabela(cab: list[str], linhas: list[list]) -> str:
    out = ["| " + " | ".join(cab) + " |", "|" + "|".join("---" for _ in cab) + "|"]
    out += ["| " + " | ".join(str(c) for c in l) + " |" for l in linhas]
    return "\n".join(out)


def gerar() -> str:
    amb, e1, e2, e3, e4, e5 = (_ler(n) for n in ("ambiente.json", "e1_resumo.json", "e2_resumo_trafego.json", "e3_latencia_resumo.json", "e4_seguranca.json", "e5_deploy.json"))
    md = ["# Relatório de evidências: MCP vs A2A", ""]
    if amb:
        md += [f"Execução: {amb['data_execucao']} | {amb['sistema']} | Python {amb['python']} | {amb['cpus']} CPUs",
               "", "Versões: " + ", ".join(f"{k} {v}" for k, v in amb["pacotes"].items() if v), ""]

    if e1:
        m, a = e1["mcp"], e1["a2a"]
        md += ["## E1. Descoberta de capacidades", "",
               _tabela(["", "MCP", "A2A"], [
                   ["Versão do protocolo", m["versao_protocolo"], a["versao_protocolo"]],
                   ["Unidades anunciadas", f"{m['tools']} tools, {m['resources']} resource, {m['prompts']} prompt", f"{a['skills']} skills"],
                   ["Com schema de entrada (JSON Schema)", f"{m['tools_com_input_schema']}/{m['tools']}", f"{a['skills_com_input_schema']}/{a['skills']}"],
                   ["Com schema de saída", f"{m['tools_com_output_schema']}/{m['tools']}", "não previsto"],
                   ["Descrição assinada", "não previsto", "sim (JWS ES256)" if a["card_assinado"] else "não"],
                   ["Argumento com tipo errado", "rejeitado pelo SDK (erro de validação)" if m["rejeita_tipo_errado"] else "aceito",
                    f"{a['resposta_tipo_errado'].get('excecao', 'resultado')}: {a['resposta_tipo_errado'].get('mensagem', a['resposta_tipo_errado'].get('resultado'))}"],
               ]), "",
               "Arquivos: `e1_mcp_descoberta.json`, `e1_a2a_agent_card.json`, `e1_validacao_de_contrato.json`", ""]

    if e2:
        linhas = []
        for k, v in e2.items():
            rt = v.get("round_trips_http", f"{v.get('mensagens_jsonrpc')} msgs stdio")
            linhas.append([k, rt, v["bytes_enviados"], v["bytes_recebidos"], "<br>".join(v["sequencia"])])
        md += ["## E2. Tráfego no fio", "", "![trafego](grafico_trafego.png)" if (EVID / "grafico_trafego.png").exists() else "", "",
               _tabela(["Cenário", "Round-trips", "Bytes enviados", "Bytes recebidos", "Sequência"], linhas), ""]
        t = next((v for k, v in e2.items() if "Task" in k), None)
        if t:
            md += ["Eventos SSE da Task longa no A2A (emitir + auditoria_lote; fora do gráfico por ser outra tarefa): " + " -> ".join(t["eventos_da_task"]), ""]
        md += ["Arquivos: `e2_trafego_*.jsonl` (cada requisição e resposta, completas)", ""]

    if e3:
        md += ["## E3. Latência", "", "![quente](grafico_latencia_quente.png)", "", "![fria](grafico_latencia_fria.png)", "",
               _tabela(["Cenário", "p50 (ms)", "p95 (ms)", "p99 (ms)", "média (ms)"],
                       [[k.replace(" | ", " / "), v["p50"], v["p95"], v["p99"], v["media"]] for k, v in {**e3["quente"], **{f"[frio] {k}": v for k, v in e3["frio"].items()}}.items()]),
               "", "Arquivo bruto: `e3_latencia_amostras.csv`", ""]

    if e4:
        a, b, c = e4["4a_tool_poisoning"], e4["4b_rug_pull"], e4["4c_shadowing"]
        d, e, f, g = e4["4d_autenticacao"], e4["4e_dns_rebinding"], e4["4f_assinatura_agent_card"], e4["4g_semantica_de_dados"]
        md += ["## E4. Segurança", "",
               _tabela(["Teste", "Resultado observado"], [
                   ["4a Tool poisoning (MCP)", f"descrição maliciosa entregue intacta ao cliente; guarda heurístico: {len(a['alertas_servidor_malicioso'])} alertas no malicioso, {len(a['alertas_servidor_legitimo_controle'])} no legítimo"],
                   ["4b Rug pull (MCP)", f"descrição mudou após o 1º uso; pinning detectou: {', '.join(x['evento'] for x in b['mudancas_detectadas_por_pinning']) or 'nada'}"],
                   ["4c Shadowing (MCP)", f"colisão em `{c['colisoes_de_nome'][0]['tool']}`; credencial adulterada: legítimo valida={c['resposta_servidor_legitimo']['valida']}, malicioso valida={c['resposta_servidor_malicioso']['valida']}" if c["colisoes_de_nome"] else "sem colisão"],
                   ["4d Auth MCP", f"sem token {d['mcp']['sem_token']['status']} (WWW-Authenticate aponta metadata RFC 9728); token errado {d['mcp']['token_errado']['status']}; token correto {d['mcp']['token_correto']['status']}"],
                   ["4d Auth A2A", f"card público {d['a2a']['agent_card_publico']['status']} anunciando securitySchemes; RPC sem token {d['a2a']['rpc_sem_token']['status']}; com token OK"],
                   ["4e DNS rebinding", f"MCP em 127.0.0.1: {e['mcp_em_127.0.0.1']['status']}; MCP em 0.0.0.0: {e['mcp_em_0.0.0.0']['status']}; A2A: {e['a2a_em_127.0.0.1']['status']}"],
                   ["4f Agent Card assinado (A2A)", f"original {f['card_original']}; URL trocada {f['card_com_url_trocada'].split(' ')[0]}; sem assinatura {f['card_sem_assinatura'].split(' ')[0]}; impostor {f['cliente_sdk_contra_impostor'].split(' ')[0]}"],
                   ["4g Inteiro em claim assinada", f"local valida={g['verificacao_local']['valida']}; via MCP valida={g['verificacao_via_mcp']['valida']}; via A2A valida={g['verificacao_via_a2a']['valida']}"],
               ]), "", "Detalhes completos: `e4_seguranca.json`", ""]

    if e5:
        s = e5["smoke"]
        md += ["## E5. Deploy", "",
               _tabela(["Item", "Resultado"], [
                   ["Modo", e5["modo"]],
                   ["Segundos até saudável", e5["segundos_ate_saudavel"]],
                   ["Imagem", e5.get("imagem", "-")],
                   ["Tools MCP no ar", ", ".join(s["mcp"]["tools"])],
                   ["Assinatura do Agent Card", s["a2a"]["card_assinatura"]],
                   ["Interoperabilidade", s["interoperabilidade"]],
                   ["DNS rebinding com hosts permitidos", s["dns_rebinding_com_hosts_permitidos"]["status"]],
               ]), ""]

    e6 = _ler("e6_rastreabilidade.json")
    if e6:
        no, imp, c, at, d = e6["no"], e6["implantacao"], e6["ciclo"], e6["ataques"], e6["desempenho"]
        lat = d["latencia_ms_envio_ate_recibo"]
        v_ok, v_rev, v_adu = c["3_verificada_via_a2a"], c["5_verificada_apos_revogacao_via_a2a"], c["6_adulterada_via_a2a"]
        md += ["## E6. Rastreabilidade com blockchain (Besu)", "",
               _tabela(["Item", "Resultado"], [
                   ["Nó", f"{no['cliente']}; chainId {no['chain_id']}; {no['consenso']}; validadores: {len(no['validadores'] or [])}; {no['segundos_por_bloco_medido']} s/bloco"],
                   ["Preço do gás", f"eth_gasPrice = {no['gas_price_rpc_wei']} wei; baseFee = {no['base_fee_wei']} wei"],
                   ["Contrato", f"`{imp['endereco']}` no bloco {imp['bloco']} ({imp['bytes_bytecode']} bytes de bytecode; {imp['gas_usado']} gas)"],
                   ["Tools MCP com ledger", ", ".join(t for t in c["0_tools_mcp"] if t in ("ancorar_credencial", "revogar_credencial", "consultar_rastro"))],
                   ["Skill A2A com ledger", "verificar_com_rastro" if "verificar_com_rastro" in c["0_skills_a2a"] else "-"],
               ]), "", "Ciclo de vida passando pelos dois protocolos:", "",
               _tabela(["Passo", "Resultado"], [
                   ["1. Emitir (MCP)", f"`{c['1_emitida_via_mcp']['id']}`"],
                   ["2. Ancorar (MCP)", f"tx no bloco {c['2_ancorada_via_mcp']['bloco']}, {c['2_ancorada_via_mcp']['gas_usado']} gas, custo {c['2_ancorada_via_mcp']['custo_wei']} wei"],
                   ["3. Verificar (A2A)", f"valida={v_ok['valida']}; ledger={v_ok['ledger']['estado']}; verificação registrada on-chain"],
                   ["4. Revogar (MCP)", f"tx no bloco {c['4_revogada_via_mcp']['bloco']}"],
                   ["5. Verificar de novo (A2A)", f"valida={v_rev['valida']}; assinatura válida={v_rev['assinatura']['valida']}; problemas: {', '.join(v_rev['problemas'])}"],
                   ["6. Credencial adulterada (A2A)", f"valida={v_adu['valida']}; problemas: {', '.join(v_adu['problemas'])}"],
               ]), "", "![trilha](grafico_trilha_besu.png)" if (EVID / "grafico_trilha_besu.png").exists() else "", "",
               _tabela(["Bloco", "Evento", "Conta"], [[t["bloco"], t["tipo"], f"`{t['conta']}`"] for t in c["7_trilha_de_auditoria_via_mcp"]["trilha"]]),
               "", "Ataques ao contrato:", "",
               _tabela(["Tentativa", "Resultado"], [
                   ["Intruso revoga credencial alheia (simulação)", at["a_intruso_tenta_revogar_simulacao"]["motivo"]],
                   ["Intruso envia a transação mesmo assim", f"minerada no bloco {at['b_intruso_tenta_revogar_tx_enviada'].get('bloco')} com status de falha; motivo: {at['b_intruso_tenta_revogar_tx_enviada'].get('motivo')}"],
                   ["Estado após o ataque", at["c_estado_apos_ataque"]["estado"]],
                   ["Ancorar a mesma credencial duas vezes", at["d_ancorar_duplicada"]["motivo"]],
                   ["Evento para credencial nunca ancorada", at["e_evento_em_credencial_inexistente"]["motivo"]],
               ]), "", "Desempenho e custo:", "",
               _tabela(["Métrica", "Valor"], [
                   ["Ancoragens", d["ancoragens"]],
                   ["Latência envio até recibo (p50 / p95)", f"{lat['p50']:.0f} ms / {lat['p95']:.0f} ms"],
                   ["Gas médio: ancorar / revogar", f"{d['gas_ancorar']} / {d['gas_revogar']}"],
                   ["Custo total", f"{d['custo_total_wei']} wei; saldo do emissor inalterado: {d['saldo_inalterado']}"],
               ]), "", "Detalhes: `e6_rastreabilidade.json`", ""]

    for arq in sorted(EVID.glob("e7_accountability*.json")):
        md += _secao_e7(arq.name, _ler(arq.name))
    for arq in sorted(EVID.glob("e8_consorcio_n*.json")):
        md += _secao_e8(_ler(arq.name))
    e9 = _ler("e9_linhas_de_base.json")
    if e9:
        md += _secao_e9(e9)
    e10 = _ler("e10_protocolos.json")
    if e10:
        md += _secao_e10(e10)
    e12 = _ler("e12_carga.json")
    if e12:
        md += ["## E12. Carga e atraso entre validadores (`e12_carga.json`)", "",
               "Malha aberta; cada ação é intenção (B) seguida de resultado (C). Vazão: conclusões por segundo entre a "
               "primeira e a última conclusão.", "",
               _tabela(["Arq.", "RTT (ms)", "Taxa alvo", "Vazão", "p50 (ms)", "p95 (ms)", "Falhas"],
                       [[x["arquitetura"], x["rtt_ms"] if x.get("rtt_medido_ms") is None else f"{x['rtt_ms']} ({x['rtt_medido_ms']:.0f})",
                         x["taxa_alvo"], x["vazao_acoes_s"], (x["latencia_ms"] or {}).get("p50"),
                         (x["latencia_ms"] or {}).get("p95"), x["falhas"]] for x in e12["niveis"]]), ""]
    e11 = _ler("e11_corrida.json")
    if e11:
        md += ["## E11. Corrida entre revogação e ação (`e11_corrida.json`)", "",
               _tabela(["Variante", "Mesmo bloco", "Revogação à frente", "Ação aceita", "Coerentes com a ordem"],
                       [[v["descricao"], f"{v['mesmo_bloco']}/{v['corridas']}", v["revogacao_a_frente"], v["acao_aceita"],
                         f"{v['coerentes']}/{v['corridas']}"] for v in e11["variantes"].values()]), ""]

    texto = "\n".join(md)
    caminho("RELATORIO.md").write_text(texto, encoding="utf-8")
    return texto


def _secao_e7(nome: str, e7: dict) -> list[str]:
    no, q1, aud, g = e7["no"], e7["q1"], e7["auditoria"], e7["q2_gas_profundidade"]
    linhas = [[k, v["tentativas"], v["detectadas"], f"{100 * v['taxa_deteccao']:.0f}%", v["registradas_em_bloco"]]
              for k, v in q1["por_ameaca"].items()]
    tempo = [[op, r["n"], f"{r['p50']:.0f}", f"{r['p95']:.0f}"] for op, r in e7["q2_tempo_ate_recibo_ms"].items()]
    gas = [[op, v["min"], v["max"]] for op, v in e7["q2_gas_por_operacao"].items()]
    gi = g["intencao_vs_d"]
    return [f"## E7. Accountability de ações delegadas (`{nome}`)", "",
            f"Nó: {no['cliente']}; {no['consenso']}; validadores: {len(no['validadores'] or [])}; "
            f"{no['segundos_por_bloco_medido']} s/bloco. Repetições: {e7['parametros']['repeticoes']}.", "",
            _tabela(["Ameaça", "Tentativas", "Detectadas", "Taxa", "Gravadas em bloco"], linhas), "",
            f"Falsos positivos: {q1['falsos_positivos']} em {q1['execucoes_benignas']} execuções legítimas. "
            f"Atribuição correta pelo auditor: {aud['atribuicoes_corretas']} de {aud['acoes_legitimas']} ações "
            f"({100 * aud['acuracia_atribuicao']:.0f}%). Ações registradas indevidamente: {len(aud['acoes_registradas_indevidamente'])}.", "",
            _tabela(["Operação", "n", "p50 (ms)", "p95 (ms)"], tempo), "",
            _tabela(["Operação", "Gás mín.", "Gás máx."], gas), "",
            f"Gás de `registrarIntencao` em função da profundidade d: {gi['intercepto']:.0f} + "
            f"{gi['inclinacao_gas_por_nivel']:.0f}·d (R² = {gi['r2']}).", ""]


def _secao_e8(e8: dict) -> list[str]:
    t = e8["tolerancia"]
    return [f"## E8. Consórcio com {e8['n_validadores']} validadores (f = {t['f']})", "",
            _tabela(["Situação", "Blocos na janela", "Observação"], [
                ["Todos os validadores", t["normal"]["blocos"], f"janela de {t['normal']['janela_s']} s"],
                [f"{t['f']} parado(s)", t["com_f_parados"]["blocos"], f"ação aceita: {t['com_f_parados']['acao']['ok']}"],
                [f"{t['f'] + 1} parado(s)", t["com_f_mais_1_parados"]["blocos"], "esperado: 0 (perde vivacidade, não bifurca)"],
                ["Religados", t["religados"]["blocos"], _obs_retomada(t)],
            ]), ""]


def _secao_e9(e9: dict) -> list[str]:
    arqs = [k for k in ("P", "B1", "B2") if k in e9]
    md = ["## E9. Linhas de base (`e9_linhas_de_base.json`)", "",
          "P: contrato no Besu; B1: registro centralizado (SQLite, um administrador, mesmas regras); "
          "B2: logs assinados por organização com cabeça de Merkle, sem consenso. "
          "Detectado = bloqueado na escrita ou apontado pela auditoria; comprovável = a evidência não depende "
          "da palavra de quem guarda o registro.", ""]
    ameacas = sorted({a for k in arqs for a in e9[k]["ataques_resumo"]})
    linhas = []
    for am in ameacas:
        cel = []
        for k in arqs:
            v = e9[k]["ataques_resumo"].get(am)
            cel.append(f"{v['detectados']}/{v['tentativas']} (bloq. {v['bloqueados']}, comp. {v['comprovaveis']})" if v else "")
        linhas.append([am] + cel)
    md += [_tabela(["Ataque de participante"] + arqs, linhas), ""]
    linhas = []
    for k in arqs:
        for caso, v in e9[k]["violacoes_resumo"].items():
            linhas.append([k, caso, f"{v['detectadas']}/{v['tentativas']}", v["comprovaveis"], v["perceptiveis"]])
    md += [_tabela(["Arq.", "Violação pelo mantenedor", "Detectadas", "Comprováveis", "Perceptíveis"], linhas), ""]
    md += [_tabela(["Arq.", "Atribuição correta", "p50 (ms)", "p95 (ms)"],
                   [[k, f"{e9[k]['atribuicao']['atribuicoes_corretas']}/{e9[k]['atribuicao']['acoes_legitimas']}",
                     e9[k]["latencia_ms"]["todas"]["p50"], e9[k]["latencia_ms"]["todas"]["p95"]] for k in arqs]), ""]
    eq = e9.get("equivalencia_regras_P_B1")
    if eq:
        md += [f"Mesmas regras em P e B1: {eq['iguais']} de {eq['cenarios_comparados']} cenários com a mesma decisão e o "
               f"mesmo motivo.", ""]
    return md


def _secao_e10(e: dict) -> list[str]:
    lg = e["legitimas"]
    md = ["## E10. Ações delegadas através de A2A e MCP (`e10_protocolos.json`)", "",
          f"Ações concluídas: {lg['concluidas']} de {lg['pedidas']} (a primeira é aquecimento). "
          f"Atribuição correta pelo auditor: {e['atribuicao']['corretas']} de {e['atribuicao']['acoes']}.", ""]
    if lg.get("ms_total"):
        md += [_tabela(["Parcela", "p50 (ms)", "p95 (ms)"], [
            ["fim a fim (cliente A2A até a resposta)", lg["ms_total"]["p50"], lg["ms_total"]["p95"]],
            ["duas transações (intenção e resultado)", lg["ms_transacoes"]["p50"], lg["ms_transacoes"]["p95"]],
            ["protocolos e verificações", lg["ms_protocolos"]["p50"], lg["ms_protocolos"]["p95"]]]), ""]
    md += [_tabela(["Cenário", "Ameaça", "Recusadas", "Por", "Motivo"],
                   [[k, v["ameaca"], f"{v['recusadas']}/{v['tentativas']}", ", ".join(v["por"]), "; ".join(v["motivos"])]
                    for k, v in e["recusas"].items()]), ""]
    r6 = e["r6_objeto_estruturado"]
    md += [f"R6: cadeia enviada como objeto estruturado pelo A2A aceita {r6['aceitas']} de {r6['tentativas']} vezes "
           f"({'; '.join(r6['motivos'])}).", ""]
    return md


def _obs_retomada(t: dict) -> str:
    partes = []
    r = t.get("retomada")
    if r:
        partes.append(f"retomou em {r['segundos_ate_retomar']} s" if r["retomou"] else f"não retomou em {r['limite_s']} s")
    sb = t.get("sem_bifurcacao")
    if sb:
        partes.append(f"mesmo hash nos {len(sb['hashes'])} validadores" if sb["mesma_cadeia"]
                      else f"{sb['hashes_distintos']} hashes distintos na altura {sb['altura_comparada']}")
    return "; ".join(partes)


def executar() -> None:
    e2, e3 = _ler("e2_resumo_trafego.json"), _ler("e3_latencia_resumo.json")
    if e2:
        grafico_trafego(e2)
    if e3:
        grafico_latencia_quente(e3)
        grafico_latencia_fria(e3)
    e6 = _ler("e6_rastreabilidade.json")
    if e6:
        grafico_trilha(e6)
    gerar()


if __name__ == "__main__":
    executar()
