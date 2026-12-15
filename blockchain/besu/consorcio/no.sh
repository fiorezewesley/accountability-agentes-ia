#!/bin/bash
# Sobe o validador de indice I (1..N). O no 1 e o bootnode dos demais.
# Cada validador representa uma organizacao do consorcio; IP fixo 172.30.0.(10+I).
set -euo pipefail
I="$1"
REDE=/rede
DIR=$(sed -n "${I}p" "$REDE/ordem.txt")
[ -n "$DIR" ] || { echo "validador $I nao existe nesta rede"; exit 1; }
BOOT=$(sed -n "1p" "$REDE/ordem.txt")
PUB=$(tr -d '\n' < "${BOOT}key.pub"); PUB="${PUB#0x}"
EXTRA=()
if [ "$I" != "1" ]; then EXTRA+=(--bootnodes="enode://${PUB}@172.30.0.11:30303"); fi
mkdir -p "$REDE/dados$I"
echo "[consorcio] validador $I: $(basename "$DIR")"
exec besu \
  --genesis-file="$REDE/gerado/genesis.json" \
  --node-private-key-file="${DIR}key" \
  --data-path="$REDE/dados$I" \
  --p2p-host="172.30.0.$((10 + I))" --p2p-port=30303 \
  "${EXTRA[@]}" \
  --min-gas-price=0 \
  --revert-reason-enabled=true \
  --rpc-http-enabled --rpc-http-host=0.0.0.0 --rpc-http-port=8545 \
  --rpc-http-api=ETH,NET,WEB3,QBFT,TXPOOL,ADMIN \
  --host-allowlist="*" \
  --logging=INFO
