#!/bin/bash
# Inicializa e sobe um no Besu QBFT com 1 validador (rede local, gas gratuito).
# 1a execucao: gera chave do validador + genesis com extraData QBFT usando a ferramenta oficial.
set -euo pipefail

REDE=/rede
if [ ! -f "$REDE/gerado/genesis.json" ]; then
  echo "[lab] gerando chave do validador e genesis QBFT..."
  besu operator generate-blockchain-config \
    --config-file=/config/qbft-config.json \
    --to="$REDE/gerado" \
    --private-key-file-name=key
fi

DIR_CHAVE=$(ls -d "$REDE"/gerado/keys/*/ | head -n 1)
echo "[lab] validador: $(basename "$DIR_CHAVE")"
mkdir -p "$REDE/dados"

exec besu \
  --genesis-file="$REDE/gerado/genesis.json" \
  --node-private-key-file="${DIR_CHAVE}key" \
  --data-path="$REDE/dados" \
  --min-gas-price=0 \
  --revert-reason-enabled=true \
  --discovery-enabled=false \
  --rpc-http-enabled \
  --rpc-http-host=0.0.0.0 \
  --rpc-http-port=8545 \
  --rpc-http-api=ETH,NET,WEB3,QBFT,TXPOOL \
  --host-allowlist="*" \
  --logging=INFO
