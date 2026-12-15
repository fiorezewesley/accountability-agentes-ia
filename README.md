# accountability-agentes-ia

Registro de ações delegadas entre agentes de organizações distintas em ledger permissionado (Hyperledger Besu, QBFT), com integração aos protocolos MCP e A2A.

O contrato `RegistroAccountability` verifica delegação encadeada com atenuação de escopo, revogação em cascata e registro de cada ação pelas duas partes (intenção e resultado). As linhas de base B1 (registro centralizado) e B2 (logs assinados por organização) recebem a mesma carga para comparação.

## Requisitos

- Linux, Python 3.12, Docker com Docker Compose
- Node.js, apenas para recompilar o contrato

## Instalação

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-lab.txt
```

## Execução

| Comando | Experimento |
|---|---|
| `python executar_lab.py` | E1 a E5: descoberta, tráfego, latência, segurança e implantação de MCP e A2A |
| `python executar_lab.py e6` | E6: ancoragem de credenciais via MCP e A2A |
| `bash rodar_e7_e8.sh` | E7 e E8: ataques A1 a A5, gás por profundidade, consórcio com 4 e 7 validadores |
| `bash rodar_e9.sh` | E9: comparação com B1 e B2 |
| `python executar_lab.py e10` | E10: ação delegada via A2A e MCP |
| `python executar_lab.py e11` | E11: corrida entre revogação e ação |
| `bash rodar_e12.sh` | E12: carga e atraso de rede entre validadores |

Os resultados ficam em `evidencias/`. Os scripts sobem e derrubam a rede com Docker Compose. O nó único e o consórcio usam a porta 18545; rode um de cada vez.

## Estrutura

```
blockchain/    contratos e configuração do Besu (nó único e consórcio)
core/          credenciais, delegação, regras e cliente do contrato
baselines/     B1 (SQLite) e B2 (logs assinados com árvore de Merkle)
mcp_server/    servidor MCP
a2a_agent/     agente A2A
clientes/      cliente A2A
ferramentas/   proxy de gravação e utilitários
experimentos/  E1 a E12
evidencias/    dados das execuções
```

## Licença

MIT
