# blockchain

- `contratos/RegistroAccountability.sol`: delegação, revogação, intenções e resultados.
- `contratos/RegistroRastreabilidade.sol`: ancoragem de credenciais (E6).
- `besu/qbft-config.json`: gênese QBFT (chainId 1337, bloco de 1 s, gás com preço zero).
- `besu/iniciar.sh`: nó único, usado por `docker-compose.besu.yml`.
- `besu/consorcio/`: consórcio com 4 ou 7 validadores, usado por `docker-compose.besu-consorcio.yml`.

Recompilar os contratos: `npm install solc@0.8.38 && node blockchain/contratos/compilar.js`.

As chaves em `core/rastreabilidade.py` são chaves públicas de teste do Besu. Não use em rede real.
