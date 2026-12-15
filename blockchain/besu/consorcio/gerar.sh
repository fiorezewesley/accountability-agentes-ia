#!/bin/bash
# Gera, uma unica vez, as chaves dos N validadores e o genesis QBFT do consorcio.
# N vem de LAB_N_VALIDADORES (4 ou 7). Cada N tem sua propria pasta de rede (consorcio-nN).
set -euo pipefail
N="${LAB_N_VALIDADORES:-4}"
REDE=/rede
if [ ! -f "$REDE/gerado/genesis.json" ]; then
  echo "[consorcio] gerando $N validadores..."
  sed "s/\"count\": 1/\"count\": $N/" /config/qbft-config.json > /tmp/qbft-n.json
  besu operator generate-blockchain-config \
    --config-file=/tmp/qbft-n.json --to="$REDE/gerado" --private-key-file-name=key
fi
ls -d "$REDE"/gerado/keys/*/ | sort > "$REDE/ordem.txt"
echo "[consorcio] validadores:"; cat "$REDE/ordem.txt"
